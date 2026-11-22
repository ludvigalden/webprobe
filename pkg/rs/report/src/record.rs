//! What a step record carries besides its outcome: elisions, declared
//! limitations, not-run causes and the presentation fields.

use std::fmt;
use std::path::PathBuf;

use crate::code::{Code, is_kebab};

/// Why a skipped matrix cell did not run. A class conflict is never a
/// reason: it refuses the whole document at vet, and a driver refusal
/// inside a cell is an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SkipReason {
    /// An earlier cell failed or errored and the run bails.
    Bail,
    /// An infrastructure failure stopped the matrix.
    Infra,
}

impl SkipReason {
    pub const ALL: [SkipReason; 2] = [SkipReason::Bail, SkipReason::Infra];

    pub fn spelling(self) -> &'static str {
        ["bail", "infra"][self as usize]
    }
}

/// Where an eval-class script came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EvalSource {
    Eval,
    /// An `init-script` installation counts as one eval use.
    InitScript,
}

/// Something a step did that the verdict cannot vouch for. An elision is
/// declared on its record and counted in the summary; it never changes
/// the exit code.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Elision {
    /// An executed `wait-at-least`.
    DurationWait { ms: u64, reason: String },
    /// An `optional=#true` step that absorbed this code into warn.
    OptionalMiss { code: Code },
    /// A matrix cell that did not run; declared on the cell record only.
    MatrixCellSkipped { reason: SkipReason },
    /// An executed `eval` or an `init-script` installation.
    Eval { source: EvalSource, reason: String },
}

impl Elision {
    /// The elision class as printed.
    pub fn spelling(&self) -> &'static str {
        match self {
            Elision::DurationWait { .. } => "duration-wait",
            Elision::OptionalMiss { .. } => "optional-miss",
            Elision::MatrixCellSkipped { .. } => "matrix-cell-skipped",
            Elision::Eval { .. } => "eval",
        }
    }
}

impl fmt::Display for Elision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = self.spelling();
        match self {
            Elision::DurationWait { ms, reason } => write!(f, "{class} {ms}ms reason={reason:?}"),
            Elision::OptionalMiss { code } => write!(f, "{class} {code}"),
            Elision::MatrixCellSkipped { reason } => write!(f, "{class} {}", reason.spelling()),
            Elision::Eval {
                source: EvalSource::Eval,
                reason,
            } => write!(f, "{class} reason={reason:?}"),
            Elision::Eval {
                source: EvalSource::InitScript,
                reason,
            } => write!(f, "{class} init-script reason={reason:?}"),
        }
    }
}

/// A coverage gap the run declares beside its verdict. Unlike an
/// elision it belongs to the run, not to a step, and is not counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limitation {
    /// Binary artifacts are not scanned for secret bytes.
    BinaryArtifactsUnscanned,
    /// `guard csp-violation` cannot observe violations on light.
    CspUnobservableOnLight,
    /// A popup no block wrapped is unobservable on light.
    PopupsUnobservableOnLight,
    /// `scroll` cannot reproduce lazy loading faithfully on light.
    ScrollLazyLoadOnLight,
    /// `wait-fonts` holds trivially on light.
    WaitFontsTrivialOnLight,
    /// A persistent context started from external state.
    PersistentContextStartState,
    /// Client certificates are not presented over QUIC.
    MtlsNotOverQuic,
    /// `each overflow=elide` dropped this many items past its limit.
    EachTruncated { items: u64 },
    /// The document was refused for a secret literal, and the input
    /// persists with the literal inside it.
    SecretLiteralRefused,
    /// The browser was launched with its sandbox disabled, which only a
    /// root caller gets.
    SandboxDisabledAtRoot,
    /// The launched binary's identity matches no verified revision, so
    /// its capabilities are the class's conservative set.
    UnverifiedBrowserIdentity,
    /// `guard external=record` is in force, but no executor observes
    /// external requests yet, so the verdict lists none.
    ExternalRequestsUnrecorded,
    /// The host mounts cgroup v1: the grant's hard memory limit and CPU
    /// quota hold, but nothing throttles below the limit and a kernel
    /// OOM kill takes one process, the rest ended by the holder.
    CgroupV1Enforcement,
}

impl Limitation {
    /// The limitation as printed, without its count.
    pub fn spelling(self) -> &'static str {
        match self {
            Limitation::BinaryArtifactsUnscanned => "binary-artifacts-unscanned",
            Limitation::CspUnobservableOnLight => "csp-unobservable-on-light",
            Limitation::PopupsUnobservableOnLight => "popups-unobservable-on-light",
            Limitation::ScrollLazyLoadOnLight => "scroll-lazy-load-on-light",
            Limitation::WaitFontsTrivialOnLight => "wait-fonts-trivial-on-light",
            Limitation::PersistentContextStartState => "persistent-context-start-state",
            Limitation::MtlsNotOverQuic => "mtls-not-over-quic",
            Limitation::EachTruncated { .. } => "each-truncated",
            Limitation::SecretLiteralRefused => "secret-literal-refused",
            Limitation::SandboxDisabledAtRoot => "sandbox-disabled-at-root",
            Limitation::UnverifiedBrowserIdentity => "unverified-browser-identity",
            Limitation::ExternalRequestsUnrecorded => "external-requests-unrecorded",
            Limitation::CgroupV1Enforcement => "cgroup-v1-enforcement",
        }
    }

    /// Every limitation kind; `EachTruncated` with no items.
    pub const ALL: [Limitation; 13] = [
        Limitation::BinaryArtifactsUnscanned,
        Limitation::CspUnobservableOnLight,
        Limitation::PopupsUnobservableOnLight,
        Limitation::ScrollLazyLoadOnLight,
        Limitation::WaitFontsTrivialOnLight,
        Limitation::PersistentContextStartState,
        Limitation::MtlsNotOverQuic,
        Limitation::EachTruncated { items: 0 },
        Limitation::SecretLiteralRefused,
        Limitation::SandboxDisabledAtRoot,
        Limitation::UnverifiedBrowserIdentity,
        Limitation::ExternalRequestsUnrecorded,
        Limitation::CgroupV1Enforcement,
    ];
}

impl fmt::Display for Limitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Limitation::EachTruncated { items } => {
                write!(f, "each truncated: {items} items past limit")
            }
            Limitation::SecretLiteralRefused => {
                f.write_str("secret-literal-refused: input persisted verbatim")
            }
            other => f.write_str(other.spelling()),
        }
    }
}

/// Why a check was present but not reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotRunCause {
    /// It sat in an untaken branch or a loop body that ran zero times.
    Branch,
    /// An earlier error or infrastructure failure aborted its page.
    AbortedPage,
    /// The run bailed after an earlier FAIL or error.
    Bail,
}

impl NotRunCause {
    pub const ALL: [NotRunCause; 3] = [
        NotRunCause::Branch,
        NotRunCause::AbortedPage,
        NotRunCause::Bail,
    ];

    pub fn spelling(self) -> &'static str {
        ["branch", "aborted-page", "bail"][self as usize]
    }
}

/// A check's expectation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Expected {
    pub op: String,
    pub value: String,
    pub tol: Option<String>,
}

/// An `as=` step's capture.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capture {
    pub name: String,
    pub kind: String,
    pub secret: bool,
}

/// How the text encoding presents a capture line. Presentation of one
/// field in one encoding only: it never decides whether the event is
/// written, and the structured encodings always carry the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Show {
    Value,
    Json,
    Table,
    Path,
    None,
}

impl Show {
    /// Every presentation, in flag order.
    pub const ALL: [Show; 5] = [Show::Value, Show::Json, Show::Table, Show::Path, Show::None];

    /// The presentation as spelled in documents and events.
    pub fn spelling(self) -> &'static str {
        ["value", "json", "table", "path", "none"][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ArtifactKind {
    Screenshot,
    Download,
    Html,
    Har,
    Axe,
    HttpBody,
}

impl ArtifactKind {
    /// Every artifact kind, in table order.
    pub const ALL: [ArtifactKind; 6] = [
        ArtifactKind::Screenshot,
        ArtifactKind::Download,
        ArtifactKind::Html,
        ArtifactKind::Har,
        ArtifactKind::Axe,
        ArtifactKind::HttpBody,
    ];

    /// The kind as printed.
    pub fn spelling(self) -> &'static str {
        ["screenshot", "download", "html", "har", "axe", "http-body"][self as usize]
    }
}

/// A file a step persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Artifact {
    pub kind: ArtifactKind,
    /// Absolute path.
    pub path: PathBuf,
    /// Path relative to the artifact store.
    pub rel: String,
    pub sha256: String,
}

const fn all_kebab(spellings: &[&str]) -> bool {
    let mut i = 0;
    while i < spellings.len() {
        if !is_kebab(spellings[i]) {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    all_kebab(&[
        "bail",
        "infra",
        "duration-wait",
        "optional-miss",
        "matrix-cell-skipped",
        "eval",
        "init-script",
        "binary-artifacts-unscanned",
        "csp-unobservable-on-light",
        "scroll-lazy-load-on-light",
        "wait-fonts-trivial-on-light",
        "persistent-context-start-state",
        "mtls-not-over-quic",
        "each-truncated",
        "secret-literal-refused",
        "branch",
        "aborted-page",
        "suspect-zero-duration",
        "value",
        "json",
        "table",
        "path",
        "none",
        "screenshot",
        "download",
        "html",
        "har",
        "axe",
        "http-body",
    ]),
    "elision, limitation, skip, not-run and flag spellings must be kebab-case"
);

impl Expected {
    pub fn new(op: impl Into<String>, value: impl Into<String>, tol: Option<String>) -> Self {
        Self {
            op: op.into(),
            value: value.into(),
            tol,
        }
    }
}

impl Capture {
    pub fn new(name: impl Into<String>, kind: impl Into<String>, secret: bool) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            secret,
        }
    }
}

impl Artifact {
    pub fn new(
        kind: ArtifactKind,
        path: PathBuf,
        rel: impl Into<String>,
        sha256: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            path,
            rel: rel.into(),
            sha256: sha256.into(),
        }
    }
}

/// A step record's presentation fields: where the step is, what it
/// observed and how long it took. None of them affects the exit code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Detail {
    /// Stable step address, such as `page:portal/3.2`.
    pub path: String,
    /// 1-based source line in the persisted input.
    pub line: Option<u32>,
    /// The document node name.
    pub node: String,
    pub label: Option<String>,
    /// A check's actual operand, or a read's captured value.
    pub observed: Option<String>,
    pub expected: Option<Expected>,
    pub capture: Option<Capture>,
    pub show: Option<Show>,
    pub artifacts: Vec<Artifact>,
    pub started_ms: u64,
    /// `None` only before the step finished; a run records it always.
    pub duration_ms: Option<u64>,
    /// The resolved browser class name.
    pub class: Option<String>,
    /// Which transport served a `provider` step: `"subprocess"` or
    /// `"callback"`. `None` on every other step.
    pub provider_via: Option<&'static str>,
}

/// One matrix cell, named by its coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cell {
    coords: Vec<(String, String)>,
    skipped: Option<SkipReason>,
    seq: u64,
}

impl Cell {
    /// A cell at these coordinates, in declaration order.
    pub fn new(coords: Vec<(String, String)>) -> Self {
        Self {
            coords,
            skipped: None,
            seq: 0,
        }
    }

    /// The cell did not run, for this reason.
    #[must_use]
    pub fn skipped(mut self, reason: SkipReason) -> Self {
        self.skipped = Some(reason);
        self
    }

    pub fn coords(&self) -> &[(String, String)] {
        &self.coords
    }

    pub fn skip_reason(&self) -> Option<SkipReason> {
        self.skipped
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn set_seq(&mut self, seq: u64) {
        self.seq = seq;
    }

    /// The cell's address segment, for example
    /// `matrix{width=320,scheme=dark}`.
    pub fn id(&self) -> String {
        let pairs: Vec<String> = self
            .coords
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!("matrix{{{}}}", pairs.join(","))
    }

    /// The elision a skipped cell declares on its record.
    pub fn elision(&self) -> Option<Elision> {
        self.skipped
            .map(|reason| Elision::MatrixCellSkipped { reason })
    }

    /// Whether every coordinate has a non-empty key and value that an
    /// address can carry unambiguously.
    pub(crate) fn well_formed(&self) -> bool {
        let clean = |text: &str| {
            !text.is_empty()
                && !text
                    .chars()
                    .any(|c| matches!(c, ',' | '=' | '{' | '}') || c.is_whitespace())
        };
        !self.coords.is_empty() && self.coords.iter().all(|(k, v)| clean(k) && clean(v))
    }
}
