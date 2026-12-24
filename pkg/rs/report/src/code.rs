//! The runtime and infrastructure code vocabulary: one table, each code
//! with one spelling, one exit class and one meaning.

use std::fmt;

use crate::exit::Exit;

/// Declares every code once: its variant, spelling, exit class, whether a
/// retry may end differently (`retry` or `final`) and meaning.
macro_rules! codes {
    (@retry retry) => {
        true
    };
    (@retry final) => {
        false
    };
    ($($variant:ident => $spelling:literal, $class:ident, $retry:ident, $summary:literal;)+) => {
        /// A named runtime or infrastructure outcome. Spellings are
        /// stable.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Code {
            $(#[doc = $summary] $variant,)+
        }

        impl Code {
            /// Every code, in table order.
            pub const ALL: &'static [Code] = &[$(Code::$variant,)+];

            const SPELLINGS: &'static [&'static str] = &[$($spelling,)+];

            const CLASSES: &'static [Exit] = &[$(Exit::$class,)+];

            const RETRYABLE: &'static [bool] = &[$(codes!(@retry $retry),)+];

            const SUMMARIES: &'static [&'static str] = &[$($summary,)+];

            /// The code as printed: stable across releases.
            pub fn spelling(self) -> &'static str {
                Self::SPELLINGS[self as usize]
            }

            /// The exit code a run raises when this code is its cause.
            pub fn class(self) -> Exit {
                Self::CLASSES[self as usize]
            }

            /// Whether re-running the same document on the same host may
            /// end differently because the cause lies in the host, the
            /// transport or the queue, not in the document or the page.
            pub fn retryable(self) -> bool {
                Self::RETRYABLE[self as usize]
            }

            /// What the code means, in one line.
            pub fn summary(self) -> &'static str {
                Self::SUMMARIES[self as usize]
            }
        }
    };
}

codes! {
    LocatorZero => "locator-zero", Error, final,
        "a single-element locator matched no element";
    LocatorAmbiguous => "locator-ambiguous", Error, final,
        "a single-element locator matched more than one element";
    LocatorOrdinalRange => "locator-ordinal-range", Error, final,
        "a locator ordinal beyond the count its locator matched, naming the count";
    LocatorAxScope => "locator-ax-scope", Error, final,
        "a role or label locator used where the accessibility tree cannot scope it";
    LocatorDomScope => "locator-scope", Error, final,
        "a text or focused locator used where its webprobe-side match list cannot scope";
    LocatorUnparseable => "locator-unparseable", Error, final,
        "a locator's interpolated text does not follow the locator grammar";
    AttrAbsent => "attr-absent", Error, final,
        "the element exists but lacks the attribute read";
    ValueAbsent => "value-absent", Error, final,
        "the element exists but has no value property to read";
    NavigationFailed => "navigation-failed", Error, retry,
        "the browser refused the navigation or could not reach the url";
    StepTimeout => "step-timeout", Error, final,
        "a step's own deadline passed before its condition held";
    SessionTimeout => "session-timeout", Error, final,
        "the session's wall-clock budget ran out under a running command";
    CommandTimeout => "command-timeout", Error, retry,
        "a session command's own `deadline_ms` passed before the command finished";
    BoundExhausted => "bound-exhausted", Error, final,
        "a bounded loop's `until` never held within its bound";
    StylePropUnknown => "style-prop-unknown", Error, final,
        "the engine does not report a requested style property";
    HitTestEmpty => "hit-test-empty", Error, final,
        "the point a hit-test read names hits no element";
    ScreenshotFailed => "screenshot-failed", Error, final,
        "the browser refused or could not produce a screenshot";
    PixelsUnreadable => "pixels-unreadable", Error, final,
        "the image a pixels step reads is missing or not a decodable png";
    PixelsOutOfRange => "pixels-out-of-range", Error, final,
        "the `at` point a pixels sample names lies outside the image";
    PixelsColorInvalid => "pixels-color-invalid", Error, final,
        "a `fg=` or `bg=` colour a pixels contrast read cannot parse";
    EvalFailed => "eval-failed", Error, final,
        "an `eval` script threw, or answered a value json cannot carry";
    EvalResultTooLarge => "eval-result-too-large", Error, final,
        "an `eval` answered more than the eval size bound";
    FieldAbsent => "field-absent", Error, final,
        "a list field's sub-locator matched nothing in one item";
    UnsetVariable => "unset-variable", Error, final,
        "a variable left unset by an optional miss was used";
    SecretTooShort => "secret-too-short", Error, final,
        "a secret bound at run time is shorter than the secret floor";
    ListCompareMode => "list-compare-mode", Error, final,
        "a comparison over a list-typed operand outside `count-eq` and `contains-any`";
    ListOperandRequired => "list-operand-required", Error, final,
        "a list comparison whose actual operand is not a list at run time";
    CountExpectedInvalid => "count-expected-invalid", Error, final,
        "a `count-eq` whose expected operand is not a nonnegative integer at run time";
    DriverCapabilityRefused => "driver-capability-refused", Error, final,
        "the driver refused a step its browser class cannot perform";
    KeyUnsupported => "key-unsupported", Error, final,
        "a key chord whose key the input layer cannot dispatch";
    CookieUnmatched => "cookie-unmatched", Error, final,
        "a cookie read by name matched zero or several cookies, not one";
    CookieWriteFailed => "cookie-write-failed", Error, final,
        "the browser refused to store a cookie in the context's jar";
    ProcessOptionsFrozen => "process-options-frozen", Error, final,
        "a session context asks for browser-process options other than the ones its first context froze";
    ContextOptionsDiffer => "context-options-differ", Error, final,
        "a session re-enters a named context with options it did not open with";
    ResponseUnmatched => "response-unmatched", Error, final,
        "no response matched the pattern a response container waited for";
    DownloadFailed => "download-failed", Error, final,
        "the download a container waited for failed or was canceled";
    HttpFailed => "http-failed", Error, retry,
        "the request an `http` step made failed at the transport layer";
    TripwireLayoutRead => "tripwire-layout-read", Error, final,
        "an `eval` under `class light` read layout";
    StabilityTruncated => "stability-truncated", Error, final,
        "the per-element jump buffer filled before the stability read drained it";
    AxeTruncated => "axe-truncated", Error, final,
        "the axe audit found more violating nodes than one read answers";
    NodeToolchainUnavailable => "node-toolchain-unavailable", Infra, final,
        "no pnpm or npx on PATH for an external-tool audit step";
    NodePackageFailed => "node-package-failed", Infra, retry,
        "the pinned package an external-tool audit step runs did not install, run, or answer";
    ExternalToolTimeout => "external-tool-timeout", Infra, retry,
        "an external-tool audit step passed its deadline and was killed";
    ProviderOpFailed => "provider-op-failed", Error, final,
        "a provider returned a well-formed error for its operation";
    ProviderOpUnknown => "provider-op-unknown", Error, final,
        "an operation the provider did not declare among its ops";
    DynamicVacuous => "dynamic-vacuous", Vacuous, final,
        "no check executed, or under `purpose extract` no required capture executed";
    Sigint => "sigint", Sigint, retry,
        "the run was interrupted by SIGINT";
    Sigterm => "sigterm", Sigterm, retry,
        "the run was interrupted by SIGTERM";
    LightpandaMissing => "lightpanda-missing", Infra, final,
        "no working lightpanda binary for `class light`";
    BrowserInstallMissing => "browser-install-missing", Infra, final,
        "the managed browser for `class full` is not installed";
    BrowserInstallUnverifiable => "browser-install-unverifiable", Infra, final,
        "a browser binary exists but its version probe failed";
    BrowserChecksumMismatch => "browser-checksum-mismatch", Infra, final,
        "a downloaded browser does not match its pinned checksum";
    BrowserPathSharedCache => "browser-path-shared-cache", Infra, final,
        "a browser path override points into a shared cache";
    BrowserPathMissing => "browser-path-missing", Infra, final,
        "a browser path override names no file";
    BrowserInstallBusy => "browser-install-busy", Infra, retry,
        "another process holds the browser install lock";
    BrowserServedRefused => "browser-served-refused", Infra, retry,
        "relmap was found but could not serve the pinned browser build";
    BinaryLacksExtensions => "binary-lacks-extensions", Infra, final,
        "a headless-shell build was selected where extensions are needed";
    BinaryLacksClientCert => "binary-lacks-client-cert", Infra, final,
        "a headless-shell build was selected where a client certificate is needed";
    BinaryLacksPersistentProfile => "binary-lacks-persistent-profile", Infra, final,
        "a headless-shell build was selected where a persistent profile is needed";
    ProfileVersionNewer => "profile-version-newer", Infra, final,
        "a persistent profile was written by a newer browser";
    NssToolsMissing => "nss-tools-missing", Infra, final,
        "the NSS tools needed to install a client certificate are missing";
    PolicyWriteRefused => "policy-write-refused", Infra, final,
        "the browser policy directory could not be written";
    MtlsInstallBusy => "mtls-install-busy", Infra, retry,
        "another process holds the client-certificate install lock";
    RequestWillNotFit => "request-will-not-fit", Infra, final,
        "the reservation can never fit within the resource budget";
    LeaseTimeout => "lease-timeout", Infra, retry,
        "no lease was granted within the queue timeout";
    RunTimeout => "run-timeout", Infra, retry,
        "the document's whole-run deadline (`timeout run-ms`) expired";
    CgroupDelegationMissing => "cgroup-delegation-missing", Infra, final,
        "the cgroup subtree needed for enforcement is not delegated";
    ScopeCreateFailed => "scope-create-failed", Infra, retry,
        "the per-grant cgroup scope could not be created";
    OverReservationKill => "over-reservation-kill", Infra, retry,
        "the browser exceeded 1.5 times its reservation and was killed";
    ProbeUnreadable => "probe-unreadable", Infra, retry,
        "a host or cgroup resource probe could not be read";
    LedgerUnusable => "ledger-unusable", Infra, final,
        "the lease ledger is unwritable or on a network filesystem";
    IdReuse => "id-reuse", Infra, retry,
        "a grant id was already present in the ledger";
    LaunchWithoutGrant => "launch-without-grant", Infra, final,
        "a browser launch was attempted without a grant";
    BackendLaunchFailed => "backend-launch-failed", Infra, retry,
        "the browser failed to launch or its protocol connection failed";
    DriverUnavailable => "driver-unavailable", Infra, final,
        "a browser was resolved and launched under its grant, but no driver exists to run steps";
    BackendCrashed => "backend-crashed", Infra, retry,
        "the browser exited during the run";
    ServePortOccupied => "serve-port-occupied", Infra, retry,
        "the derived serve port was already held, so no serve started";
    ServeReadinessExpired => "serve-readiness-expired", Infra, retry,
        "a serve accepted no connection within its readiness bound";
    ServeExited => "serve-exited", Infra, final,
        "a serve process exited before it was ready";
    ServePortLingering => "serve-port-lingering", Infra, retry,
        "the serve port was still held after the serve stopped";
    ServeUnhealthy => "serve-unhealthy", Infra, retry,
        "a serve's health path answered no healthy response within its bound";
    ServeCrashed => "serve-crashed", Infra, retry,
        "a serve process exited during the run";
    RunLive => "run-live", Infra, retry,
        "a run's grant is live or its liveness cannot be proved, so its directory is not touched";
    PinExists => "pin-exists", Infra, final,
        "a pinned copy of the run already exists and is never overwritten";
    PersistenceFailed => "persistence-failed", Infra, retry,
        "the run directory, input or a declared artifact was not persisted";
    InputTooLarge => "input-too-large", Infra, final,
        "stdin exceeded the input size limit";
    ProviderUnreachable => "provider-unreachable", Infra, retry,
        "a provider timed out, was unreachable, or broke the protocol";
    ProviderTimeout => "provider-timeout", Infra, retry,
        "a provider call exceeded its per-call timeout";
    RedactionFailed => "redaction-failed", Infra, final,
        "redaction or the secret leak scan failed internally";
    CaptureBelowMin => "capture-below-min", Error, final,
        "a `list` or `count` read produced fewer items than its `min=` requires";
    CaptureTooLargeInline => "capture-too-large-inline", Error, final,
        "an inline capture, or the inline captures together, exceeded the ceiling; save the capture instead";
    SourceUnavailable => "source-unavailable", Error, final,
        "the main document's response body could not be read from the browser";
    AppendOverflow => "append-overflow", Error, final,
        "a `list … append-to=` read would take its accumulation past `append-limit=`, and the overflow policy is `fail`";
    SecretUnresolved => "secret-unresolved", Error, final,
        "a secret reference its source refused: no signed-in `op` session, no such item or key, or an empty answer";
    SecretUnreachable => "secret-unreachable", Infra, retry,
        "a secret source's program is missing or could not be started, or it answered what no secret can be";
    SecretTimeout => "secret-timeout", Infra, retry,
        "a secret source outlived its bound, itself or through a process it left holding its \
         output, and its whole process group was ended";
    FetchTooLarge => "fetch-too-large", Error, final,
        "a `fetch` body passed its `max-bytes` ceiling and was cut off; the partial file is removed";
    FetchIncomplete => "fetch-incomplete", Error, retry,
        "the connection ended before a `fetch` body's declared length had arrived";
    SecretMalformed => "secret-malformed", Error, final,
        "a secret source exited zero with an answer that is not one clean line";
    PatternInvalid => "pattern-invalid", Error, final,
        "a pattern known only at run time (an interpolated `matches`, `not-matches` or `expect-all-matches` operand) does not compile, or names a capture group it lacks";
    HostRefused => "host-refused", Error, final,
        "the `allow-hosts` guard refused a navigation's own request, or a redirect of it";
    ActionNoEffect => "action-no-effect", Error, final,
        "a `check`, `uncheck` or `fill` left its element as it was: a disabled or read-only one, or one with no such state";
    OperandInvalid => "operand-invalid", Error, final,
        "an operand holds a value its check cannot compare: text where a number is needed, or no list or record where one is";
    PageGone => "page-gone", Error, final,
        "the page closed itself, or left for another, while a step worked on it";
}

pub(crate) const fn is_kebab(spelling: &str) -> bool {
    let bytes = spelling.as_bytes();
    if bytes.is_empty() || bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let allowed = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || (byte == b'-' && bytes[i - 1] != b'-');
        if !allowed {
            return false;
        }
        i += 1;
    }
    true
}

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

const fn table_is_well_formed() -> bool {
    let spellings = Code::SPELLINGS;
    let mut i = 0;
    while i < spellings.len() {
        if !is_kebab(spellings[i]) {
            return false;
        }
        // A code names a cause for a non-zero exit; usage has no causes
        // beyond the command line itself.
        if matches!(Code::CLASSES[i], Exit::Pass | Exit::Usage) {
            return false;
        }
        let mut j = i + 1;
        while j < spellings.len() {
            if same(spellings[i], spellings[j]) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    table_is_well_formed(),
    "runtime codes must be unique kebab-case spellings with a non-zero class"
);

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}
