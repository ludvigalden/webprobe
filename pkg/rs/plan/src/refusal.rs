//! Plan refusals: one table of stable codes, and the refusal a document
//! receives, placed at the source location that caused it.

use std::fmt;

/// Declares every refusal code once: its variant, its spelling, and
/// what it refuses.
macro_rules! codes {
    ($($variant:ident => $spelling:literal, $summary:literal;)+) => {
        /// Why the plan refused a document. Spellings are stable.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Code {
            $(#[doc = $summary] $variant,)+
        }

        impl Code {
            /// Every code, in table order.
            pub const ALL: &'static [Code] = &[$(Code::$variant,)+];

            /// The code as printed: stable across releases.
            pub fn spelling(self) -> &'static str {
                match self {
                    $(Code::$variant => $spelling,)+
                }
            }

            /// What the code refuses, in one line.
            pub fn summary(self) -> &'static str {
                match self {
                    $(Code::$variant => $summary,)+
                }
            }
        }
    };
}

codes! {
    FullOnlyUnderLight => "full-only-under-light",
        "a step that needs a capability the light class does not have (layout, paint, coordinate input and the like) under `class light`";
    DownloadsUnsupportedUnderLight => "downloads-unsupported-under-light",
        "a `download` under a light revision whose declaration does not carry downloads";
    InFrameUnsupportedUnderLight => "in-frame-unsupported-under-light",
        "an `in-frame` under `class light`, where frame scoping is full-only";
    PopupsUnsupportedUnderLight => "popups-unsupported-under-light",
        "a `popup` under `class light`, where the engine announces no popup target";
    PopupPageName => "popup-page-name",
        "a `page` inside a `popup` block that does not carry the block's name";
    PopupNameTaken => "popup-name-taken",
        "a `popup` whose name is already a page name of the document";
    ClassConflict => "class-conflict",
        "a command-line class that would lower the document's own declared class";
    OpaqueUnderLight => "opaque-under-light",
        "`eval` or `init-script` under `class light`";
    LightCardinality => "light-cardinality",
        "more than one page in one context under `class light`";
    CapabilityUnverifiedUnderLight => "capability-unverified-under-light",
        "a step whose light-class capability awaits a recorded verification, under `class light`";
    EngineUnderLight => "engine-under-light",
        "`--engine` naming a full-class engine while the document runs on class light";
    EngineLacksCapability => "engine-lacks-capability",
        "a step needing a capability the selected engine's declaration does not carry";
    Forbidden => "forbidden",
        "a construct the document's `forbid` header excludes";
    WaitCapExceeded => "wait-cap-exceeded",
        "a `wait-at-least` longer than the effective wait cap";
    WaitCapRange => "wait-cap-range",
        "a `wait-cap` outside the range a document may raise the cap to";
    EvalTimeoutExceeded => "eval-timeout-exceeded",
        "an `eval` timeout above the eval time bound";
    UnboundVariable => "unbound-variable",
        "a reference to a name not bound on every path before it";
    Rebinding => "rebinding",
        "a name bound twice in one scope, or shadowing an outer binding";
    InterpolationMalformed => "interpolation-malformed",
        "a `${` that does not open a well-formed reference";
    InterpolationEscape => "interpolation-escape",
        "`$${`, which is not an escape: no literal `${` is defined";
    SecretLiteral => "secret-literal",
        "a secret given as a literal in the document";
    SecretBodySaved => "secret-body-saved",
        "an `http` step that both marks its answer secret and saves its body to the run tree";
    LiteralList => "literal-list",
        "a literal where only a captured or file-sourced list is admitted";
    ListCompareMode => "list-compare-mode",
        "a comparison mode outside the closed list modes `count-eq` and `contains-any`";
    ListOperandRequired => "list-operand-required",
        "a list comparison whose actual operand cannot hold a captured or file-sourced list";
    CountExpectedInvalid => "count-expected-invalid",
        "a `count-eq` whose expected operand is not a nonnegative integer";
    EachHandle => "each-handle",
        "an `each` loop variable used as a live element handle";
    DeadAxis => "dead-axis",
        "a matrix axis that no step in the matrix reads";
    AxisNotLiteral => "axis-not-literal",
        "a matrix axis value that is neither a literal nor a `from=` reference to a host read vet performs, so the cell set is not known before the lease";
    IncludeInputMissing => "include-input-missing",
        "an `include` that does not supply a name the fragment reads";
    IncludeInputExtra => "include-input-extra",
        "an `include` input the fragment never reads";
    IncludeCycle => "include-cycle",
        "fragments that include each other";
    IncludeDepth => "include-depth",
        "a chain of includes deeper than the include depth bound";
    ImportEscapesRoot => "import-escapes-root",
        "an import that resolves outside the document root";
    ImportDepth => "import-depth",
        "an import written in an imported document";
    ImportNotFragment => "import-not-fragment",
        "an imported document that holds anything but fragments";
    ImportRepeated => "import-repeated",
        "one file imported more than once";
    ImportCount => "import-count",
        "more imports than the import count bound";
    PathEscapesRoot => "path-escapes-root",
        "a host path that resolves outside the document root";
    HostFileMissing => "host-file-missing",
        "a host file a `const-from`, `read-file`, `upload`, `body-file` or `init-script` names that does not exist or cannot be read under the document root, or an `init-script` naming neither text nor a file";
    HostReadUnmatched => "host-read-unmatched",
        "a host read that selects nothing: a `glob` matching no file, a `json-path` or `pattern` selecting nothing, a file that is not the format named";
    HostPathUnresolved => "host-path-unresolved",
        "a host path interpolating a value not known before the lease: a capture, env read, provider answer, loop variable, secret, or a param with no value";
    ServeDirMissing => "serve-dir-missing",
        "a `serve` whose directory does not resolve under the document root";
    ServeForm => "serve-form",
        "a `serve` that names both or neither of `dir` and `command`";
    ServeCommandMissing => "serve-command-missing",
        "a `serve` whose command does not resolve to an executable under the document root";
    ProbeRepeated => "probe-repeated",
        "more than one `probe` in a document";
    HeaderRepeated => "header-repeated",
        "a header item written more than once";
    StepOutsidePage => "step-outside-page",
        "a page step with no page to run in";
    ContextDuplicate => "context-duplicate",
        "two contexts with one name";
    ContextOpensNothing => "context-opens-nothing",
        "a context that opens no page or request, so nothing it sets up is ever used";
    ContextOptionOrder => "context-option-order",
        "a context option after the context's first page or request";
    ProcessOptionMismatch => "process-option-mismatch",
        "a browser-process option that differs between the run's contexts";
    ProcessOptionRepeated => "process-option-repeated",
        "a browser-process option written twice in one context";
    ExtensionProfileMissing => "extension-profile-missing",
        "an `extension` whose content scripts run only in the browser's default context, so the run must also name a `persistent-profile`";
    ExtensionForceInvalid => "extension-force-invalid",
        "a `force-extension` whose id or update url is not one the browser policy accepts";
    PageClosed => "page-closed",
        "a page used or closed after it was closed";
    PageUnknown => "page-unknown",
        "`close-page` naming no page of its context";
    HttpRelativeWithoutBase => "http-relative-without-base",
        "a context-level `http` with a relative URL and no `base`";
    CookieScopeMissing => "cookie-scope-missing",
        "a `set-cookie` with neither `url=` nor `domain=` to bind it to the jar";
    ScreenshotOneOf => "screenshot-one-of",
        "a screenshot without exactly one of scope, target and rect";
    TolWithoutApprox => "tol-without-approx",
        "`tol=` on a comparison whose operator is not `approx`";
    OptionalNotApplicable => "optional-not-applicable",
        "`optional=#true` on a read that has no absence to absorb";
    LoopBoundZero => "loop-bound-zero",
        "a loop bound of zero";
    LoopCeilingExceeded => "loop-ceiling-exceeded",
        "nested loops whose worst-case iteration count, the product of the bounds along one nesting path, exceeds the fixed ceiling";
    RetryUntilConditionMissing => "retry-until-condition-missing",
        "a `retry-until` with no `until` condition to retry toward";
    LocatorMalformed => "locator-malformed",
        "a locator that does not follow the locator grammar";
    LocatorOrdinal => "locator-ordinal",
        "a locator ordinal that is zero or not canonical";
    LocatorPredicate => "locator-predicate",
        "a locator predicate the locator kind does not admit";
    LocatorRegex => "locator-regex",
        "a locator regular expression that does not compile";
    StaticVacuous => "static-vacuous",
        "a probe with no check site, so no run of it can claim anything";
    UnderReserve => "under-reserve",
        "a `reserve` field below the class default";
    ReserveExceedsBudget => "reserve-exceeds-budget",
        "a `reserve` field above the effective resource budget";
    PolicyDenied => "policy-denied",
        "an item the vetting host's policy denies: a host path, `serve`, `import`, `eval` or `init-script`, `har`, or a `reserve` above the host's cap";
    ProviderUndeclared => "provider-undeclared",
        "a provider name no session claim or manifest entry declares";
    ProviderManifestInvalid => "provider-manifest-invalid",
        "a provider manifest that cannot be read, parsed or contained";
    ExtractNoCapture => "extract-no-capture",
        "a `purpose extract` probe with no required capture site, so no run of it can claim anything";
    CaptureSaveSecret => "capture-save-secret",
        "a capture marked `secret=#true` that also says `save=#true`: a secret capture is never a file";
    CaptureSaveWithoutAs => "capture-save-without-as",
        "a read that says `save=#true` but binds no `as=` name, so there is nothing to save";
    CaptureStorageMinBytes => "capture-storage-min-bytes",
        "a `capture-storage` whose `min-bytes` is outside 0..=1048576";
    HtmlForm => "html-form",
        "an `html` read whose options exclude one another: `source=` with a target, `inner=`, `outer=`, `all=`, `shadow=` or `min=`, `inner=`, `outer=` or `all=` with no target, `inner=` with `outer=`, or `min=` without `all=`";
    ExtractWithoutReason => "extract-without-reason",
        "a `purpose extract` header with no `reason=`, so the declared mode names no why";
    IdentityInvalid => "identity-invalid",
        "an `identity` that names neither `user-agent=` nor `accept-language=`, holds an empty or control-character value, or is written twice in one context";
    ProxyInvalid => "proxy-invalid",
        "a `proxy` whose url is not `http://host:port` or `https://host:port` (under `class light`, not `http://host:port`), whose `bypass=` is empty or malformed (under `class light`, holds an entry libcurl's NO_PROXY cannot match), or that stands in a session segment or beside a `lighthouse` step";
    ProxyCredentialsLiteral => "proxy-credentials-literal",
        "a `proxy` carrying a credential as a literal: userinfo in its url, or a `credentials=` that is not `${NAME}` of a secret `param`";
    IdentityImpersonationUnderLight => "identity-impersonation-under-light",
        "an `identity` whose `user-agent=` names \"Mozilla\" under `class light`, whose engine forbids such an agent and keeps its own";
    AppendLimitMissing => "append-limit-missing",
        "a `list` with `append-to=` and no `append-limit=`, so the accumulation has no bound";
    AppendLimitRange => "append-limit-range",
        "an `append-limit=` that is zero or above the loop ceiling";
    AppendOutsideLoop => "append-outside-loop",
        "a `list` with `append-to=` that stands in no `repeat` or `each`, or that has a `retry-until` between it and the loop that would own the accumulation";
    AppendShape => "append-shape",
        "a `list` with `append-to=` that has no `field` rows, or whose field set differs from another `list` appending to the same name";
    AppendBoundMismatch => "append-bound-mismatch",
        "`list` reads appending to one name that declare different `append-limit=`, `append-overflow=`, `secret=` or `save=` values";
    AppendOptionOrphan => "append-option-orphan",
        "an `append-limit=` or `append-overflow=` on a `list` that has no `append-to=`";
    AppendOwnerSplit => "append-owner-split",
        "`list` reads appending to one name that do not all stand in the same outermost `repeat` or `each`, so the accumulation would be recorded more than once";
    SecretReference => "secret-reference",
        "a `secret` whose reference names no source, or names one in a form it does not take";
    SecretSourceUndeclared => "secret-source-undeclared",
        "a `secret` naming a command source no manifest entry declares";
    FetchMaxBytesRange => "fetch-max-bytes-range",
        "a `fetch` whose `max-bytes` is above the ceiling a document may raise it to";
    SecretTimeoutZero => "secret-timeout-zero",
        "a `secret` step whose `timeout-ms` is zero, which would end its source before it can answer";
    PatternInvalid => "pattern-invalid",
        "a check's regular expression that does not compile, or whose `group=` it has no capture group for; or a URL pattern no address can match";
    AllowHostsPattern => "allow-hosts-pattern",
        "an `allow-hosts` entry that is no host pattern or origin, or more entries than the header holds";
    OperandLocator => "operand-locator",
        "a check or condition whose actual operand is a literal locator, which it would compare as text";
    FieldArgument => "field-argument",
        "a `field` of a `list` with an argument its kind does not read, or an `attr` without its attribute's name";
    LocatorScope => "locator-scope",
        "a `role=`, `label=` or `text=` locator where it cannot resolve: a list field's `of=`, or `role=` and `label=` inside `in-frame`";
    ValueCutByComment => "value-cut-by-comment",
        "an unquoted value ending in `:` cut short at `//`, which begins a comment: a URL written without quotes";
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// A source location: the document's path as the reading showed it and a
/// 1-based line and column.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct Site {
    pub path: String,
    pub line: u32,
    pub column: u32,
}

impl Site {
    pub fn new(path: &str, line: u32, column: u32) -> Self {
        Self {
            path: path.to_owned(),
            line,
            column,
        }
    }
}

/// One reason a document was refused, at the site that caused it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Refusal {
    pub site: Site,
    pub code: Code,
    pub message: String,
}

/// The refusals of one lowering, deduplicated and in source order.
#[derive(Default)]
pub(crate) struct Refusals(Vec<Refusal>);

impl Refusals {
    pub(crate) fn push(&mut self, code: Code, site: &Site, message: String) {
        self.0.push(Refusal {
            site: site.clone(),
            code,
            message,
        });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn into_sorted(mut self) -> Vec<Refusal> {
        self.0.sort();
        self.0.dedup();
        self.0
    }
}
