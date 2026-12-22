//! The executable program: the document lowered to a tree of contexts,
//! pages and steps, each step carrying its site. Node kinds without an
//! executor lower to [`Step::Unimplemented`], refused by name later.

use std::path::PathBuf;

use webprobe_kdl::Item;
use webprobe_kdl::Value;
use webprobe_kdl::types::{
    Button, ElementState, ExternalMode, FieldKind, FileFormat, GuardMode, LoadState, Op, Order,
    ScrollTo, SelectBy, ServiceWorkers, Show,
};

use crate::lower::Lowering;
use crate::refusal::Site;
use crate::tree::{At, Scalar};

/// One comparison, the form `if` and `until` judge.
#[derive(Clone, Debug)]
pub struct Cond {
    pub site: Site,
    pub actual: Value,
    pub op: Op,
    pub expected: Value,
    pub tol: Option<String>,
    pub label: Option<String>,
}

/// One `matrix` axis: its bound name and its values, as each cell's
/// coordinates spell them. The values are the literals the axis writes,
/// or, for an axis with `from=`, empty here and read from a host file
/// before the lease: `from` is the reference as written
/// (`${routes.ids}`), which vet resolves against the host reads and
/// the run resolves against the same read.
#[derive(Clone, Debug)]
pub struct Axis {
    pub site: Site,
    pub name: String,
    pub values: Vec<String>,
    pub from: Option<String>,
}

/// One header `param`, bound before the first step from `--set` or its
/// default.
#[derive(Clone, Debug)]
pub struct Param {
    pub site: Site,
    pub name: String,
    pub default: Option<Value>,
    pub secret: bool,
}

/// One executable step of the program, with the header facts beside it
/// on [`super::Plan`]. The fields are read by the interpreter and never
/// mutated; the tree is data, not behaviour. The enum is exhaustive on
/// purpose: a new node kind must reach every match, so it can never be
/// silently skipped.
#[derive(Clone, Debug)]
pub enum Step {
    Context {
        site: Site,
        name: Option<String>,
        /// The context's `service-workers` policy, when it wrote one.
        service_workers: Option<ServiceWorkers>,
        /// The context's declared `identity`, when it wrote one.
        identity: Option<IdentityRecord>,
        children: Vec<Step>,
    },
    Page {
        site: Site,
        name: Option<String>,
        children: Vec<Step>,
    },
    ClosePage {
        site: Site,
        name: String,
    },
    Goto {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        url: String,
        wait_until: LoadState,
    },
    History {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        wait_until: LoadState,
        which: History,
    },
    WaitLoad {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        state: LoadState,
    },
    /// `wait <target> <state>`: the condition wait over one element.
    Wait {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        state: ElementState,
    },
    WaitNetworkIdle {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        quiet_ms: u64,
        max_inflight: u64,
    },
    WaitAnimations {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        within: Option<String>,
    },
    WaitFonts {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
    },
    WaitText {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        op: Op,
        expected: String,
    },
    WaitUrl {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        op: Op,
        expected: String,
    },
    /// The one duration wait, its cap already vetted.
    WaitAtLeast {
        site: Site,
        ms: u64,
        reason: String,
    },
    /// A bounded poll: the reads inside, then the `until` judgement.
    RetryUntil {
        site: Site,
        label: Option<String>,
        check: Cond,
        every_ms: u64,
        max: u64,
        children: Vec<Step>,
    },
    PageRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        /// `save=`: `Some(true)` always a file, `Some(false)` never, `None` the
        /// document's `capture-storage`.
        save: Option<bool>,
        secret: bool,
        show: Show,
        title: bool,
    },
    ElementRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        /// `save=`: `Some(true)` always a file, `Some(false)` never, `None` the
        /// document's `capture-storage`.
        save: Option<bool>,
        secret: bool,
        show: Show,
        target: String,
        kind: ElementKind,
    },
    /// `html`: the rendered document, one element or every match, as
    /// its inner (the default) or outer HTML, or the main document as received.
    HtmlRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        save: Option<bool>,
        secret: bool,
        show: Show,
        /// The locator, or `None` for the whole document (`document`
        /// is the same spelling).
        target: Option<String>,
        inner: bool,
        all: bool,
        source: bool,
        shadow: bool,
        /// `min=N` with `all=#true`: fewer matches is the step error
        /// `capture-below-min`.
        min: Option<u64>,
    },
    AttrRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        /// `save=`: `Some(true)` always a file, `Some(false)` never, `None` the
        /// document's `capture-storage`.
        save: Option<bool>,
        secret: bool,
        show: Show,
        target: String,
        name: String,
    },
    ListRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        /// `save=`: `Some(true)` always a file, `Some(false)` never, `None` the
        /// document's `capture-storage`.
        save: Option<bool>,
        secret: bool,
        show: Show,
        target: String,
        fields: Vec<Field>,
        limit: Option<u64>,
        /// `min=N`: fewer items than this is the step error
        /// `capture-below-min`. Unset, and `0`, make an empty list a
        /// value. It judges this read's own rows, never an accumulation.
        min: Option<u64>,
        /// `append-to=`: this read's rows join an accumulation across
        /// the iterations of the enclosing loop.
        append: Option<Append>,
    },
    Count {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
        /// `min=N`: a count below this is the step error
        /// `capture-below-min`.
        min: Option<u64>,
    },
    /// `style <locator> { props … }`: computed properties, one record
    /// per matched element when `all=#true`.
    StyleRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
        props: Vec<String>,
        pseudo: Option<String>,
        all: bool,
    },
    /// `box <locator>`: the element's geometry, `x y width height` in
    /// CSS pixels.
    BoxRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
        all: bool,
    },
    /// `overflow-x [<within>]`: scroll and client width of the page or
    /// one scroll container.
    OverflowRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        within: Option<String>,
    },
    /// `hit-test <x> <y>`: the element one viewport point hits.
    HitTest {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        x: String,
        y: String,
    },
    /// `cls`: the cumulative layout shift so far, optionally eliding
    /// the shifts of named elements.
    ClsRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        elide: Vec<String>,
    },
    /// `stability-arm`: open the per-element jump observation window;
    /// the instrument itself is the driver's, installed at page open.
    StabilityArm {
        site: Site,
        label: Option<String>,
    },
    /// `stability`: the per-element jump events since the window
    /// opened, eliding the jumps of named elements.
    StabilityRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        elide: Vec<String>,
    },
    /// `axe [<scope>]`: the pinned axe-core audit, its bundle resolved
    /// through the global node toolchain and injected by webprobe
    /// itself; each violated rule on each node binds one record.
    Axe {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        scope: Option<String>,
        tags: Vec<String>,
    },
    /// `lighthouse <url>`: the pinned Lighthouse against the url, run
    /// under the run's grant with the run's own full-class browser.
    Lighthouse {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        url: String,
        categories: Vec<String>,
        threshold: Option<u64>,
    },
    Click {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        button: Button,
        count: Option<u64>,
        modifiers: Vec<String>,
    },
    Fill {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        value: String,
    },
    Press {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        keys: Vec<String>,
        on: Option<String>,
    },
    /// `hover`, `focus`, `check`, `uncheck` and `tap`: one target each,
    /// one spelling apart.
    Target {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        which: TargetVerb,
    },
    Blur {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
    },
    Scroll {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: Option<String>,
        x: Option<i64>,
        y: Option<i64>,
        to: Option<ScrollTo>,
    },
    Select {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        option: String,
        by: SelectBy,
    },
    Upload {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        files: Vec<String>,
    },
    MousePath {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        steps: u64,
    },
    Wheel {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        dx: i64,
        dy: i64,
    },
    /// `remove` and `hide`: the same walk over a list of targets.
    Mutate {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        targets: Vec<String>,
        hide: bool,
    },
    SetAttr {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        name: String,
        value: String,
    },
    RemoveAttr {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        name: String,
    },
    ExpectFocused {
        site: Site,
        label: Option<String>,
        target: Option<String>,
        within: Option<String>,
        none: bool,
    },
    /// An `in-frame` block: its children run against one frame's
    /// document.
    InFrame {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        target: String,
        children: Vec<Step>,
    },
    /// `http`: a webprobe-side request bound to the context's jar.
    Http {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        method: String,
        url: String,
        body: Option<String>,
        body_file: Option<String>,
        headers: Vec<(String, String)>,
        /// The `capture` posture: an answer outside 2xx is captured
        /// instead of raising `http-failed`.
        any_status: bool,
        /// `save-body=#true`: the answer's body lands in the run tree as
        /// a declared, redacted artifact.
        save_body: bool,
        /// `redirect=manual`: the first answer binds, a 3xx included,
        /// and the transport follows no redirect.
        manual_redirect: bool,
    },
    /// `fetch "<url>" as=<name>"`: a GET whose body is written to the
    /// run tree as a file, byte-exact and never redacted. The answer
    /// must be 2xx, whole, and within `max_bytes`; nothing else is a
    /// file. The step takes no `optional`: a file is fetched or the
    /// step fails.
    Fetch {
        site: Site,
        label: Option<String>,
        timeout_ms: Option<u64>,
        url: String,
        headers: Vec<(String, String)>,
        /// The ceiling in bytes: the document's `max-bytes`, else
        /// the plan's default. Never above the plan's ceiling.
        max_bytes: u64,
        into: String,
    },
    /// `response`: run its children, then read back the first matching
    /// response.
    Response {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        pattern: String,
        method: Option<String>,
        children: Vec<Step>,
    },
    /// `expect-no-request`: run its children, then watch for
    /// `within_ms` more; a counted check that held where no request
    /// matching the pattern (and method and type, when named) was sent
    /// in all that time.
    NoRequest {
        site: Site,
        label: Option<String>,
        pattern: String,
        method: Option<String>,
        /// The request type, lower-case (`document`, `xhr`, ...).
        kind: Option<String>,
        within_ms: u64,
        children: Vec<Step>,
    },
    /// `storage`: one storage area of the page's origin.
    StorageRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        area: String,
    },
    /// `cookies`: the context's jar, whole, by name, or matched to a url.
    CookiesRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        name: Option<String>,
        url: Option<String>,
        /// `save=`: the host file under the document root the cookies
        /// read are written to as a jar, unredacted.
        save: Option<String>,
    },
    /// `load-cookies`: every cookie of a jar file under the document
    /// root into the context's jar.
    LoadCookies {
        site: Site,
        label: Option<String>,
        path: String,
    },
    /// `set-cookie`: one cookie into the context's jar.
    SetCookie {
        site: Site,
        label: Option<String>,
        name: String,
        value: String,
        url: Option<String>,
        domain: Option<String>,
        path: Option<String>,
        secure: Option<bool>,
        http_only: Option<bool>,
        same_site: Option<String>,
    },
    /// `clear-cookies`: the jar, or one cookie of it.
    ClearCookies {
        site: Site,
        label: Option<String>,
        name: Option<String>,
    },
    /// `extra-headers`: request headers every context page sends.
    ExtraHeaders {
        site: Site,
        label: Option<String>,
        headers: Vec<(String, String)>,
    },
    /// `route`: intercept matching requests and abort, fulfill or pass.
    Route {
        site: Site,
        label: Option<String>,
        pattern: String,
        action: String,
        status: Option<u64>,
        body_file: Option<String>,
        /// `body=`: the fulfilled body inline, a template.
        body: Option<String>,
        content_type: Option<String>,
        /// `method=`: only requests of this method match.
        method: Option<String>,
    },
    /// `viewport`: the context's viewport.
    Viewport {
        site: Site,
        label: Option<String>,
        width: String,
        height: String,
        dpr: Option<String>,
    },
    /// `emulate`: the static and media emulation forms.
    Emulate {
        site: Site,
        label: Option<String>,
        color_scheme: Option<String>,
        reduced_motion: Option<String>,
        media: Option<String>,
        touch: Option<bool>,
        javascript: Option<bool>,
        locale: Option<String>,
        timezone: Option<String>,
        text_zoom: Option<u64>,
    },
    /// `navigation "<pattern>"`: run its children, then bind the URL of
    /// the first main-document request they sent that matches.
    Navigation {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        pattern: String,
        children: Vec<Step>,
    },
    /// `download`: run its children, then take the download they began.
    Download {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        children: Vec<Step>,
    },
    /// `popup "name"`: run the trigger children on the opener, bind
    /// the page they open under `name` in the opener's context, run the
    /// nested `page "name"` there, and close the popup at the block's
    /// end whatever the outcome.
    Popup {
        site: Site,
        label: Option<String>,
        timeout_ms: Option<u64>,
        name: String,
        children: Vec<Step>,
    },
    /// `screenshot`: one scope — viewport, full page, one element, or a
    /// rect — written to the run tree's `shots/`.
    Screenshot {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        scope: Option<String>,
        target: Option<String>,
        rect: Option<(String, String, String, String)>,
        mask: Vec<String>,
        animations: String,
    },
    /// `pixels <image> sample|contrast|dominant|luminance`: a host-side read over
    /// a captured shot.
    Pixels {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        image: String,
        op: String,
        fg: Option<String>,
        bg: Option<String>,
        at: Option<String>,
    },
    /// `eval <script>`: opaque page script, its answer JSON only and
    /// bounded; every use an elision.
    Eval {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        /// `save=`: `Some(true)` always a file, `Some(false)` never, `None` the
        /// document's `capture-storage`.
        save: Option<bool>,
        secret: bool,
        show: Show,
        script: String,
        reason: String,
    },
    /// `init-script` as a context option: installed on every page the
    /// context opens; one elision.
    InitScript {
        site: Site,
        script: Option<String>,
        file: Option<String>,
        reason: String,
    },
    Expect {
        site: Site,
        label: Option<String>,
        actual: Value,
        op: Op,
        expected: Value,
        tol: Option<String>,
    },
    /// `expect-all-matches`: every match of `pattern` in `text`, or its
    /// capture `group`, satisfies `op expected`.
    ExpectAllMatches {
        site: Site,
        label: Option<String>,
        text: Value,
        pattern: Value,
        op: Op,
        expected: Value,
        tol: Option<String>,
        group: Option<u64>,
        allow_empty: bool,
    },
    ExpectFields {
        site: Site,
        label: Option<String>,
        actual: Value,
        rows: Vec<Row>,
    },
    ExpectOrdered {
        site: Site,
        label: Option<String>,
        list: Value,
        asc: bool,
        strict: bool,
        key: Option<String>,
    },
    ExpectSameSet {
        site: Site,
        label: Option<String>,
        actual: Value,
        expected: Value,
    },
    /// `let`: one binding, from the document or interpolated.
    /// `let`, or `set` when `persist`: a `set` binds at the walk's
    /// top level, and a session carries it to later commands.
    Let {
        site: Site,
        name: String,
        value: Value,
        secret: bool,
        optional: bool,
        /// Bound instead of `value` when a reference in it names an
        /// entry the data lacks; never for an unbound name or a null.
        default: Option<Value>,
        persist: bool,
    },
    ConstFrom {
        site: Site,
        label: Option<String>,
        path: String,
        json_path: Option<String>,
        pattern: Option<String>,
        group: Option<u64>,
        into: String,
    },
    ReadFile {
        site: Site,
        label: Option<String>,
        path: String,
        format: FileFormat,
        into: String,
    },
    Glob {
        site: Site,
        label: Option<String>,
        pattern: String,
        into: String,
    },
    Env {
        site: Site,
        name: String,
        into: String,
        optional: bool,
        /// Marked `secret=#true`: the value must clear the secret
        /// floor. Every env read is redacted, marked or not.
        secret: bool,
    },
    /// `secret "<reference>" as=<name>`: one secret of the run, named
    /// by reference and resolved from its source where the step stands.
    /// The value is always a secret, and a reference that cannot be
    /// resolved fails the step: there is no miss to absorb.
    /// [`crate::secret::parse`] tells the reference into its source.
    Secret {
        site: Site,
        label: Option<String>,
        /// The reference as the document spells it, kept whole for the
        /// refusals and the record; it is not a secret.
        reference: String,
        into: String,
        timeout_ms: Option<u64>,
    },
    /// A labelled block: no scope of its own, its label rides the step
    /// path of everything inside it.
    Group {
        site: Site,
        label: Option<String>,
        children: Vec<Step>,
    },
    If {
        site: Site,
        when: Cond,
        then: Vec<Step>,
        otherwise: Vec<Step>,
    },
    Each {
        site: Site,
        list: Value,
        item: String,
        index: Option<String>,
        limit: u64,
        /// `overflow=elide`.
        elide: bool,
        children: Vec<Step>,
    },
    Repeat {
        site: Site,
        times: u64,
        index: Option<String>,
        until: Option<Cond>,
        children: Vec<Step>,
    },
    Matrix {
        site: Site,
        label: Option<String>,
        axes: Vec<Axis>,
        children: Vec<Step>,
    },
    /// A fragment included at its site: its `input` bindings open the
    /// fragment's scope, and `as` binds the fragment's bindings as one
    /// namespace afterwards.
    Include {
        site: Site,
        /// The fragment as the include site spells it, `alias.name`.
        fragment: String,
        export: Option<String>,
        inputs: Vec<(String, Value)>,
        children: Vec<Step>,
    },
    Print {
        site: Site,
        label: Option<String>,
        value: String,
    },
    /// `provider <name> <op>`: a consumer-owned provider call. This build
    /// carries no provider transport, so the executor refuses every call
    /// by name — the D8 outcome for a provider that cannot be reached.
    Provider {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        provider: String,
        op: String,
        inputs: Vec<(String, Value)>,
    },
    /// `console`: the page's console lines since it attached, filtered.
    ConsoleRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        level: Option<webprobe_kdl::types::ConsoleLevel>,
        pattern: Option<String>,
    },
    /// A schema node the totality table classifies as executed whose
    /// match arm went missing: unreachable while the table and the arms
    /// agree, kept so drift refuses by name instead of running nothing.
    Unimplemented {
        site: Site,
        name: String,
        detail: Option<String>,
    },
}

/// The target spelling of `html` that names the whole document, the same
/// as writing no target.
/// How long `expect-no-request` keeps watching after its children
/// return, where the document does not say (`within-ms`).
pub const NO_REQUEST_WINDOW_MS: u64 = 1000;

pub const DOCUMENT_TARGET: &str = "document";

/// The header's `capture-storage`: whether a saveable capture of at
/// least `min_bytes` is a file in the run tree without saying `save=`.
/// The default is `inline`: only `save=#true` writes a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureStorage {
    pub artifacts: bool,
    pub min_bytes: u64,
}

impl Default for CaptureStorage {
    fn default() -> Self {
        Self {
            artifacts: false,
            min_bytes: crate::policy::CAPTURE_MIN_BYTES_DEFAULT,
        }
    }
}

/// The content reads that capture when written with `as=`: what the
/// page held. The environmental reads (`console`, `stability`,
/// `cookies`, `storage`) always succeed and say nothing about content,
/// so they never count. Vet counts these nodes; `Step::is_required_capture`
/// counts the steps they lower to.
pub const CAPTURE_READS: &[&str] = &[
    "url", "title", "text", "html", "value", "natural", "attr", "list", "count",
];

impl Step {
    /// The steps a container holds, in order; `None` for a step that is
    /// no container. An `if` keeps its two branches apart and is not
    /// one.
    pub fn children(&self) -> Option<&[Step]> {
        match self {
            Step::Context { children, .. }
            | Step::Page { children, .. }
            | Step::Group { children, .. }
            | Step::Each { children, .. }
            | Step::Repeat { children, .. }
            | Step::Matrix { children, .. }
            | Step::Include { children, .. }
            | Step::RetryUntil { children, .. }
            | Step::InFrame { children, .. }
            | Step::Response { children, .. }
            | Step::Navigation { children, .. }
            | Step::NoRequest { children, .. }
            | Step::Download { children, .. }
            | Step::Popup { children, .. } => Some(children),
            _ => None,
        }
    }

    /// Whether the step is a required capture site, by the rule vet
    /// counts them with: a content read with `as=`, a `download`, a
    /// `screenshot as=`, an `http save-body=#true` or a `fetch`, none of
    /// them `optional`. A run that executed one has captured something.
    /// The read variants listed here are exactly the nodes of
    /// `CAPTURE_READS`.
    pub fn is_required_capture(&self) -> bool {
        match self {
            Step::Download { optional, .. } => !optional,
            Step::Screenshot {
                optional, capture, ..
            } => !optional && capture.is_some(),
            Step::Http {
                optional,
                save_body,
                ..
            } => !optional && *save_body,
            Step::Fetch { .. } => true,
            Step::PageRead {
                optional, capture, ..
            }
            | Step::ElementRead {
                optional, capture, ..
            }
            | Step::HtmlRead {
                optional, capture, ..
            }
            | Step::AttrRead {
                optional, capture, ..
            }
            | Step::Count {
                optional, capture, ..
            } => !optional && capture.is_some(),
            Step::ListRead {
                optional,
                capture,
                append,
                ..
            } => !optional && (capture.is_some() || append.is_some()),
            _ => false,
        }
    }
}

/// The cells of a matrix's axes, first axis outermost: each cell binds
/// every axis name to one of its values.
pub fn cells(axes: &[Axis]) -> Vec<Vec<(String, String)>> {
    let mut cells: Vec<Vec<(String, String)>> = vec![Vec::new()];
    for axis in axes {
        let mut next = Vec::new();
        for cell in &cells {
            for value in &axis.values {
                let mut cell = cell.clone();
                cell.push((axis.name.clone(), value.clone()));
                next.push(cell);
            }
        }
        cells = next;
    }
    cells
}

/// Which history direction a navigation step takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    Reload,
    Back,
    Forward,
}

/// Which element property an element read returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElementKind {
    Text,
    Value,
    /// `natural <locator>`: an image's decoded size.
    Natural,
}

/// The one-target verbs that share the `Target` item shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetVerb {
    Hover,
    Focus,
    Check,
    Uncheck,
    Tap,
}

impl TargetVerb {
    pub fn spelling(self) -> &'static str {
        match self {
            TargetVerb::Hover => "hover",
            TargetVerb::Focus => "focus",
            TargetVerb::Check => "check",
            TargetVerb::Uncheck => "uncheck",
            TargetVerb::Tap => "tap",
        }
    }
}

/// The accumulation a `list … append-to=` read joins: its name, its
/// bound (`append-limit=`, vet-checked into `1..=10000`) and whether
/// rows past the bound are elided (`append-overflow=elide`) or fail the
/// step (the default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Append {
    pub to: String,
    pub limit: u64,
    pub elide: bool,
}

/// One `field` of a `list` read.
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub kind: FieldKind,
    pub of: Option<String>,
    pub attr_name: Option<String>,
}

/// One `is` row of an `expect-fields`.
#[derive(Clone, Debug)]
pub struct Row {
    pub name: String,
    pub op: Op,
    pub expected: Value,
    pub tol: Option<String>,
}

/// The header's `guard` tripwires, as the run judges them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Guards {
    pub console: GuardMode,
    pub page_error: GuardMode,
    pub csp_violation: GuardMode,
    pub external: ExternalMode,
}

impl Default for Guards {
    fn default() -> Self {
        Self {
            console: GuardMode::Fail,
            page_error: GuardMode::Fail,
            csp_violation: GuardMode::Warn,
            external: ExternalMode::Record,
        }
    }
}

/// One `client-cert` record, as provisioning consumes it. The paths
/// stay spelled relative to the document root; the caller resolves
/// them, the plan having checked containment.
#[derive(Clone, Debug)]
pub struct ClientCertRecord {
    pub site: Site,
    pub origin: String,
    pub cert_file: String,
    pub key_file: String,
    pub ca_file: Option<String>,
    pub passphrase: Option<String>,
}

/// The identity a context declared: what its pages and workers send in
/// place of the browser's own. A property the context left out stays
/// the browser's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    pub user_agent: Option<String>,
    pub accept_language: Option<String>,
}

/// The run's one `proxy`: where the browser process sends its traffic.
/// The credential is never held here: `credentials` names the secret
/// `param` whose value is `user:password`, resolved by the executor
/// from the run's bound secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyRecord {
    pub site: Site,
    /// `scheme://host:port`, spelled as written, without userinfo.
    pub url: String,
    /// The hosts that go direct, as written.
    pub bypass: Option<String>,
    /// The name of the secret `param` that holds `user:password`.
    pub credentials: Option<String>,
}

impl Program {
    /// Every `identity` a context of the document declares, in
    /// document order, with the context's name; one a repeated matrix
    /// cell restates appears once.
    pub fn identities(&self) -> Vec<(Option<String>, IdentityRecord)> {
        fn walk(steps: &[Step], found: &mut Vec<(Option<String>, IdentityRecord)>) {
            for step in steps {
                if let Step::Context {
                    name,
                    identity: Some(identity),
                    ..
                } = step
                {
                    let entry = (name.clone(), identity.clone());
                    if !found.contains(&entry) {
                        found.push(entry);
                    }
                }
                if let Some(children) = step.children() {
                    walk(children, found);
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.body, &mut found);
        found
    }
}

/// How the run's one extension arrives: an unpacked directory loaded
/// by the launch, or one the browser's policy installs from an update
/// url.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtensionMode {
    /// The unpacked extension directory, relative to the document root.
    Unpacked(String),
    /// The forced extension the browser policy installs.
    Forced(ForcedExtensionRecord),
}

/// One forced extension: its browser-policy id and the update url the
/// policy installs it from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForcedExtensionRecord {
    pub id: String,
    pub update_url: String,
}

/// The options of the run's one browser process: identical in every
/// context (the lowering refuses a mismatch), extracted from the
/// context bodies they were written in and applied by the caller at
/// resolution and launch, never as steps.
#[derive(Clone, Debug, Default)]
pub struct ProcessOptions {
    /// The caller-supplied reused profile path, relative to the
    /// document root; `None` means the run's fresh per-run profile.
    pub persistent_profile: Option<String>,
    /// The extension the run loads, unpacked or policy-forced.
    pub extension: Option<ExtensionMode>,
    /// The `ignore-https-errors` flag as the contexts wrote it.
    pub ignore_https_errors: bool,
    pub client_certs: Vec<ClientCertRecord>,
    /// The browser process's proxy, when the contexts wrote one.
    pub proxy: Option<ProxyRecord>,
}

/// The executable body of an accepted document, with the header facts
/// execution needs that the verdict does not: its `base`, the `serve`
/// roots whose origins bind before the first step, the `param`
/// records bound before the first step from `--set` or their defaults,
/// the `guard` tripwires the run watches under, and the process
/// options its one browser process is launched with.
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub base: Option<String>,
    pub serves: Vec<Serve>,
    pub params: Vec<Param>,
    pub guards: Guards,
    /// The `har` header: capture the run's browser traffic as one HAR
    /// file in the run tree's `net/`. Off unless written.
    pub har: bool,
    /// The `allow-hosts` header's entries as written, each rendered and
    /// judged as a [`crate::hosts::HostPattern`] before the first page:
    /// every request a page of the run makes goes only to them. Empty
    /// where the header is not written, and then nothing is judged.
    pub allow_hosts: Vec<String>,
    /// The header's `timeout step-ms`: the bound of a browser or `http`
    /// step that names no `timeout-ms` of its own. Audit and provider
    /// steps keep their own defaults.
    pub step_timeout_ms: Option<u64>,
    /// The header's `capture-storage`.
    pub capture_storage: CaptureStorage,
    pub process: ProcessOptions,
    pub body: Vec<Step>,
}

/// One `serve` header record as the run executes it: a static root or
/// a spawned command, exactly one of the two.
#[derive(Clone, Debug)]
pub struct Serve {
    pub site: Site,
    /// The header's `as` name, bound to the served origin.
    pub name: String,
    /// The served root, canonical and under the document root.
    pub dir: Option<PathBuf>,
    /// The spawned command, canonical, executable and under the
    /// document root; the lease injects its port through the
    /// `WEBPROBE_SERVE_PORT` environment variable.
    pub command: Option<PathBuf>,
    /// The health path polled until it answers healthy, bounded.
    pub health: Option<String>,
    /// The `Content-Security-Policy` every response carries, or none.
    pub csp: Option<String>,
}

/// Every schema node that stands as a step has an executor in `step`'s
/// match. The two lists together must cover exactly the schema's nodes:
/// an unclassified node fails the build, and removing one executor name
/// fails it the same way.
const EXECUTORS: &[&str] = &[
    // Structure that executes.
    "context",
    "page",
    "close-page",
    "popup",
    "in-frame",
    // Navigation.
    "goto",
    "reload",
    "back",
    "forward",
    // Interaction.
    "click",
    "fill",
    "press",
    "hover",
    "focus",
    "check",
    "uncheck",
    "tap",
    "blur",
    "scroll",
    "select",
    "upload",
    "mouse-path",
    "wheel",
    "viewport",
    "emulate",
    "remove",
    "hide",
    "set-attr",
    "remove-attr",
    "clear-cookies",
    "set-cookie",
    "load-cookies",
    "extra-headers",
    "route",
    // Waits.
    "wait",
    "wait-load",
    "wait-network-idle",
    "wait-animations-settled",
    "wait-fonts",
    "wait-url",
    "wait-text",
    "wait-at-least",
    "retry-until",
    // Reads.
    "url",
    "title",
    "text",
    "html",
    "value",
    "attr",
    "list",
    "count",
    "style",
    "box",
    "overflow-x",
    "natural",
    "hit-test",
    "storage",
    "cookies",
    "console",
    "cls",
    "stability-arm",
    "stability",
    // External-tool audits.
    "axe",
    "lighthouse",
    // Checks.
    "expect",
    "expect-all-matches",
    "expect-fields",
    "expect-focused",
    "expect-ordered",
    "expect-same-set",
    // Capture and network.
    "screenshot",
    "pixels",
    "download",
    "http",
    "fetch",
    "response",
    "navigation",
    "expect-no-request",
    // Escape hatches.
    "eval",
    "init-script",
    // Values, flow and providers.
    "let",
    "set",
    "const-from",
    "read-file",
    "glob",
    "env",
    "secret",
    "provider",
    "print",
    "group",
    "if",
    "each",
    "repeat",
    "matrix",
    "include",
];

/// Every other schema node: headers, process and context options, the
/// roots, and the children a parent's typed value absorbs — none is a
/// step of its own, so the walk skips them.
const STRUCTURAL: &[&str] = &[
    "probe",
    "fragment",
    "provider-spec",
    "secret-source",
    // Header.
    "class",
    "purpose",
    "capture-storage",
    "wait-cap",
    "base",
    "root",
    "guard",
    "timeout",
    "param",
    "serve",
    "reserve",
    "forbid",
    "har",
    "allow-hosts",
    "import",
    // Process and context options.
    "persistent-profile",
    "extension",
    "force-extension",
    "client-cert",
    "ignore-https-errors",
    "service-workers",
    "identity",
    "proxy",
    // Children a parent's typed value absorbs.
    "else",
    "until",
    "axis",
    "input",
    "field",
    "is",
    "rect",
    "header",
];

const fn same_name(a: &str, b: &str) -> bool {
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

const fn listed(list: &[&str], name: &str) -> bool {
    let mut i = 0;
    while i < list.len() {
        if same_name(list[i], name) {
            return true;
        }
        i += 1;
    }
    false
}

/// The two lists name exactly the schema's nodes, each once, and share
/// no name: every step-capable node has an executor, and no classified
/// node is both.
const fn nodes_are_total() -> bool {
    let groups = webprobe_kdl::DECLARATIONS.nodes;
    let mut declared = 0;
    let mut g = 0;
    while g < groups.len() {
        let mut n = 0;
        while n < groups[g].len() {
            let name = groups[g][n].name;
            let executed = listed(EXECUTORS, name);
            let structural = listed(STRUCTURAL, name);
            if executed == structural {
                return false;
            }
            declared += 1;
            n += 1;
        }
        g += 1;
    }
    let mut i = 0;
    while i < EXECUTORS.len() {
        let mut j = i + 1;
        while j < EXECUTORS.len() {
            if same_name(EXECUTORS[i], EXECUTORS[j]) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    let mut i = 0;
    while i < STRUCTURAL.len() {
        let mut j = i + 1;
        while j < STRUCTURAL.len() {
            if same_name(STRUCTURAL[i], STRUCTURAL[j]) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    declared == EXECUTORS.len() + STRUCTURAL.len()
}

const _: () = assert!(
    nodes_are_total(),
    "every schema node must be classified once: an executor or structural"
);

/// The executable program of a lowered document: the entry probe's (or
/// fragment document's) body with every `include` expanded at its site,
/// the header's `serve` roots, resolved by the caller, beside the
/// `base`, and the process options of the run's one browser.
pub(crate) fn build(
    lowering: &Lowering<'_, '_>,
    base: Option<String>,
    serves: Vec<Serve>,
    guards: Guards,
    har: bool,
    step_timeout_ms: Option<u64>,
    capture_storage: CaptureStorage,
) -> Program {
    let starts: Vec<At> = match lowering.probe() {
        Some(probe) => vec![probe],
        None => lowering.forest.docs[0]
            .roots
            .iter()
            .map(|node| At {
                doc: 0,
                node: *node,
            })
            .collect(),
    };
    let mut process = ProcessOptions::default();
    for (at, item) in lowering.items() {
        collect_process(lowering, at, item, &mut process);
    }
    let mut body = Vec::new();
    let mut params = Vec::new();
    for start in starts {
        if lowering.forest.node(start).name == "fragment" {
            continue;
        }
        for child in lowering.forest.node(start).children.clone() {
            let at = At {
                doc: start.doc,
                node: child,
            };
            if let Some(Item::Param(param)) = lowering.forest.node(at).item {
                params.push(Param {
                    site: lowering.forest.node(at).site.clone(),
                    name: param.name.as_str().to_owned(),
                    default: param.default.clone(),
                    secret: param.secret,
                });
                continue;
            }
            child_of(lowering, at, &mut body);
        }
    }
    Program {
        base,
        serves,
        params,
        guards,
        har,
        // The caller sets the header's `allow-hosts` entries.
        allow_hosts: Vec::new(),
        step_timeout_ms,
        capture_storage,
        process,
        body,
    }
}

/// Fold one item into the process options it configures. The lowering
/// has already refused a mismatch between contexts, so the last value
/// read is every context's value.
fn collect_process(lowering: &Lowering<'_, '_>, at: At, item: &Item, process: &mut ProcessOptions) {
    let text = |path: &webprobe_kdl::types::HostPath| path.as_str().to_owned();
    match item {
        Item::PersistentProfile(option) => {
            process.persistent_profile = Some(text(&option.path));
        }
        Item::Extension(option) => {
            process.extension = Some(ExtensionMode::Unpacked(text(&option.path)));
        }
        Item::ForcedExtension(forced) => {
            process.extension = Some(ExtensionMode::Forced(ForcedExtensionRecord {
                id: forced.id.as_str().to_owned(),
                update_url: forced.update_url.as_str().to_owned(),
            }));
        }
        Item::Flag(flag) if lowering.forest.node(at).name == "ignore-https-errors" => {
            process.ignore_https_errors = flag.enabled;
        }
        Item::Proxy(proxy) => {
            process.proxy = Some(ProxyRecord {
                site: lowering.forest.node(at).site.clone(),
                url: proxy.url.clone(),
                bypass: proxy.bypass.clone(),
                credentials: proxy
                    .credentials
                    .as_ref()
                    .and_then(|template| credential_name(template.as_str())),
            });
        }
        Item::ClientCert(cert) => process.client_certs.push(ClientCertRecord {
            site: lowering.forest.node(at).site.clone(),
            origin: cert.origin.as_str().to_owned(),
            cert_file: text(&cert.cert_file),
            key_file: text(&cert.key_file),
            ca_file: cert.ca_file.as_ref().map(text),
            passphrase: cert
                .passphrase
                .as_ref()
                .map(|word| word.as_str().to_owned()),
        }),
        _ => {}
    }
}

/// Append the step for one node; an `include` lowers to one step that
/// runs the fragment's body in the fragment's own scope. A structural
/// node never reaches here as a step — the totality table says which
/// nodes execute.
fn child_of(lowering: &Lowering<'_, '_>, at: At, into: &mut Vec<Step>) {
    let node = lowering.forest.node(at);
    let name = node.name.clone();
    if STRUCTURAL.contains(&name.as_str()) {
        return;
    }
    if name == "include"
        && let Some(Item::Include(include)) = node.item
    {
        if let Ok(fragment) = lowering.fragment_of(&include.fragment) {
            let inputs = include
                .inputs
                .as_ref()
                .map(|inputs| {
                    inputs
                        .iter()
                        .map(|(key, input)| (key.clone(), input.value.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let mut built = Vec::new();
            for child in lowering.forest.node(fragment).children.clone() {
                child_of(
                    lowering,
                    At {
                        doc: fragment.doc,
                        node: child,
                    },
                    &mut built,
                );
            }
            into.push(Step::Include {
                site: lowering.forest.node(at).site.clone(),
                fragment: include.fragment.written().to_owned(),
                export: include.r#as.as_ref().map(|name| name.as_str().to_owned()),
                inputs,
                children: built,
            });
        }
        return;
    }
    into.push(step(lowering, at, &name, node.item));
}

/// The step for one node: a typed variant per executor. The totality
/// table sends only executor-classified names here, so the fallback
/// fires only if the table and the match drift apart — it refuses by
/// name then, never running nothing.
fn step(lowering: &Lowering<'_, '_>, at: At, name: &str, item: Option<&Item>) -> Step {
    use webprobe_kdl::Item;
    let site = lowering.forest.node(at).site.clone();
    let unimplemented = |detail: Option<String>| Step::Unimplemented {
        site: site.clone(),
        name: name.to_owned(),
        detail,
    };
    let name_arg = |lowering: &Lowering<'_, '_>| -> Option<String> {
        match lowering.forest.node(at).arg(0) {
            Some(Scalar::String(text)) => Some(text.clone()),
            _ => None,
        }
    };
    match (name, item) {
        ("context", _) => Step::Context {
            site,
            name: name_arg(lowering),
            service_workers: service_workers(lowering, at),
            identity: identity(lowering, at),
            children: children(lowering, at),
        },
        ("page", _) => Step::Page {
            site,
            name: name_arg(lowering),
            children: children(lowering, at),
        },
        ("goto", Some(Item::Goto(goto))) => Step::Goto {
            site,
            label: label(goto.label.as_ref()),
            optional: goto.optional,
            timeout_ms: goto.timeout_ms,
            capture: capture(goto.r#as.as_ref()),
            secret: goto.secret,
            show: goto.show,
            url: goto.url.as_str().to_owned(),
            wait_until: goto.wait_until,
        },
        (
            "reload" | "back" | "forward",
            Some(Item::Reload(history) | Item::Back(history) | Item::Forward(history)),
        ) => Step::History {
            site,
            label: label(history.label.as_ref()),
            optional: history.optional,
            timeout_ms: history.timeout_ms,
            wait_until: history.wait_until,
            which: match name {
                "reload" => History::Reload,
                "back" => History::Back,
                _ => History::Forward,
            },
        },
        ("wait-load", Some(Item::WaitLoad(wait))) => Step::WaitLoad {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            state: wait.state,
        },
        ("wait", Some(Item::WaitFor(wait))) => Step::Wait {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            target: wait.target.as_str().to_owned(),
            state: wait.state,
        },
        ("wait-network-idle", Some(Item::WaitNetworkIdle(wait))) => Step::WaitNetworkIdle {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            quiet_ms: wait.quiet_ms,
            max_inflight: wait.max_inflight,
        },
        ("wait-animations-settled", Some(Item::WaitAnimations(wait))) => Step::WaitAnimations {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            within: wait
                .within
                .as_ref()
                .map(|within| within.as_str().to_owned()),
        },
        ("wait-fonts", Some(Item::WaitFonts(wait))) => Step::WaitFonts {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
        },
        ("wait-text", Some(Item::WaitText(wait))) => Step::WaitText {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            target: wait.target.as_str().to_owned(),
            op: wait.op,
            expected: wait.expected.as_str().to_owned(),
        },
        ("wait-url", Some(Item::WaitUrl(wait))) => Step::WaitUrl {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            op: wait.op,
            expected: wait.expected.as_str().to_owned(),
        },
        ("wait-at-least", Some(Item::WaitAtLeast(wait))) => Step::WaitAtLeast {
            site,
            ms: wait.ms,
            reason: wait.reason.clone(),
        },
        // A container: its `until` child is the comparison, read raw.
        ("retry-until", _) => {
            let node = lowering.forest.node(at);
            let check = node.children.iter().find_map(|child| {
                until_cond(
                    lowering,
                    At {
                        doc: at.doc,
                        node: *child,
                    },
                )
            });
            let Some(check) = check else {
                // Vet refuses a `retry-until` with no `until`; this is
                // the unreachable residual of a refused form.
                return unimplemented(Some("a `retry-until` without its `until`".to_owned()));
            };
            Step::RetryUntil {
                site,
                label: prop_label(lowering, at),
                check,
                every_ms: node.prop("every-ms").and_then(Scalar::number).unwrap_or(0),
                max: node.prop("max").and_then(Scalar::number).unwrap_or(0),
                children: children(lowering, at),
            }
        }
        ("url" | "title", Some(Item::Url(read) | Item::Title(read))) => Step::PageRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            save: read.save,
            secret: read.secret,
            show: read.show,
            title: name == "title",
        },
        (
            "text" | "value" | "natural",
            Some(Item::Text(read) | Item::Value(read) | Item::Natural(read)),
        ) => Step::ElementRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            save: read.save,
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            kind: match name {
                "value" => ElementKind::Value,
                "natural" => ElementKind::Natural,
                _ => ElementKind::Text,
            },
        },
        ("html", Some(Item::HtmlRead(read))) => Step::HtmlRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            save: read.save,
            secret: read.secret,
            show: read.show,
            target: read
                .target
                .as_ref()
                .map(|target| target.as_str().to_owned())
                .filter(|target| target != DOCUMENT_TARGET),
            // Innerhtml is the default of an element read; `outer=#true`
            // asks for the element's own tag.
            inner: !read.outer,
            all: read.all,
            source: read.source,
            shadow: read.shadow,
            min: read.min,
        },
        ("attr", Some(Item::AttrRead(read))) => Step::AttrRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            save: read.save,
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            name: read.name.clone(),
        },
        ("list", Some(Item::ListRead(read))) => Step::ListRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            save: read.save,
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            fields: read
                .fields
                .as_ref()
                .map(|fields| {
                    fields
                        .iter()
                        .map(|field| Field {
                            name: field.name.as_str().to_owned(),
                            kind: field.kind,
                            of: field.of.as_ref().map(|of| of.as_str().to_owned()),
                            attr_name: field.attr_name.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            limit: read.limit,
            min: read.min,
            append: read.append_to.as_ref().map(|to| Append {
                to: to.as_str().to_owned(),
                limit: read.append_limit.unwrap_or(0),
                elide: read.append_overflow == Some(webprobe_kdl::types::Overflow::Elide),
            }),
        },
        ("count", Some(Item::Count(read))) => Step::Count {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            min: read.min,
        },
        ("style", Some(Item::StyleRead(read))) => Step::StyleRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            props: read.props.clone(),
            pseudo: read.pseudo.map(|pseudo| match pseudo {
                webprobe_kdl::types::Pseudo::Before => "before".to_owned(),
                webprobe_kdl::types::Pseudo::After => "after".to_owned(),
            }),
            all: read.all,
        },
        ("box", Some(Item::BoxRead(read))) => Step::BoxRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            all: read.all,
        },
        ("overflow-x", Some(Item::OverflowRead(read))) => Step::OverflowRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            within: read
                .within
                .as_ref()
                .map(|within| within.as_str().to_owned()),
        },
        ("hit-test", Some(Item::HitTest(read))) => Step::HitTest {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            x: value_expr(&read.x),
            y: value_expr(&read.y),
        },
        ("cls", Some(Item::ClsRead(read))) => Step::ClsRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            elide: read
                .elide
                .as_ref()
                .map(|elide| {
                    elide
                        .iter()
                        .map(|locator| locator.as_str().to_owned())
                        .collect()
                })
                .unwrap_or_default(),
        },
        ("stability-arm", Some(Item::StabilityArm(arm))) => Step::StabilityArm {
            site,
            label: label(arm.label.as_ref()),
        },
        ("stability", Some(Item::StabilityRead(read))) => Step::StabilityRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            elide: read
                .elide
                .as_ref()
                .map(|elide| {
                    elide
                        .iter()
                        .map(|locator| locator.as_str().to_owned())
                        .collect()
                })
                .unwrap_or_default(),
        },
        ("axe", Some(Item::Axe(audit))) => Step::Axe {
            site,
            label: label(audit.label.as_ref()),
            optional: audit.optional,
            timeout_ms: audit.timeout_ms,
            capture: capture(audit.r#as.as_ref()),
            secret: audit.secret,
            show: audit.show,
            scope: audit.scope.as_ref().map(|scope| scope.as_str().to_owned()),
            tags: audit
                .tags
                .as_ref()
                .map(|tags| tags.as_str().split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
        },
        ("lighthouse", Some(Item::Lighthouse(audit))) => Step::Lighthouse {
            site,
            label: label(audit.label.as_ref()),
            optional: audit.optional,
            timeout_ms: audit.timeout_ms,
            capture: capture(audit.r#as.as_ref()),
            secret: audit.secret,
            show: audit.show,
            url: audit.url.as_str().to_owned(),
            categories: audit
                .categories
                .as_ref()
                .map(|categories| categories.as_str().split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            threshold: audit.threshold,
        },
        ("click", Some(Item::Click(click))) => Step::Click {
            site,
            label: label(click.label.as_ref()),
            optional: click.optional,
            timeout_ms: click.timeout_ms,
            target: click.target.as_str().to_owned(),
            button: click.button,
            count: click.count,
            modifiers: click
                .modifiers
                .as_ref()
                .map(|keys| keys.iter().map(|key| key.as_str().to_owned()).collect())
                .unwrap_or_default(),
        },
        ("fill", Some(Item::Fill(fill))) => Step::Fill {
            site,
            label: label(fill.label.as_ref()),
            optional: fill.optional,
            timeout_ms: fill.timeout_ms,
            target: fill.target.as_str().to_owned(),
            value: fill.value.as_str().to_owned(),
        },
        ("press", Some(Item::Press(press))) => Step::Press {
            site,
            label: label(press.label.as_ref()),
            optional: press.optional,
            timeout_ms: press.timeout_ms,
            keys: press
                .keys
                .iter()
                .map(|key| key.as_str().to_owned())
                .collect(),
            on: press.on.as_ref().map(|on| on.as_str().to_owned()),
        },
        (
            "hover" | "focus" | "check" | "uncheck" | "tap",
            Some(
                Item::Hover(target)
                | Item::Focus(target)
                | Item::Check(target)
                | Item::Uncheck(target)
                | Item::Tap(target),
            ),
        ) => Step::Target {
            site,
            label: label(target.label.as_ref()),
            optional: target.optional,
            timeout_ms: target.timeout_ms,
            target: target.target.as_str().to_owned(),
            which: match name {
                "hover" => TargetVerb::Hover,
                "focus" => TargetVerb::Focus,
                "check" => TargetVerb::Check,
                "uncheck" => TargetVerb::Uncheck,
                _ => TargetVerb::Tap,
            },
        },
        ("blur", Some(Item::Blur(blur))) => Step::Blur {
            site,
            label: label(blur.label.as_ref()),
            optional: blur.optional,
            timeout_ms: blur.timeout_ms,
        },
        ("scroll", Some(Item::Scroll(scroll))) => Step::Scroll {
            site,
            label: label(scroll.label.as_ref()),
            optional: scroll.optional,
            timeout_ms: scroll.timeout_ms,
            target: scroll.target.as_ref().map(|t| t.as_str().to_owned()),
            x: scroll.x,
            y: scroll.y,
            to: scroll.to,
        },
        ("select", Some(Item::Select(select))) => Step::Select {
            site,
            label: label(select.label.as_ref()),
            optional: select.optional,
            timeout_ms: select.timeout_ms,
            target: select.target.as_str().to_owned(),
            option: select.option.as_str().to_owned(),
            by: select.by,
        },
        ("upload", Some(Item::Upload(upload))) => Step::Upload {
            site,
            label: label(upload.label.as_ref()),
            optional: upload.optional,
            timeout_ms: upload.timeout_ms,
            target: upload.target.as_str().to_owned(),
            files: upload
                .files
                .iter()
                .map(|file| file.as_str().to_owned())
                .collect(),
        },
        ("mouse-path", Some(Item::MousePath(path))) => Step::MousePath {
            site,
            label: label(path.label.as_ref()),
            optional: path.optional,
            timeout_ms: path.timeout_ms,
            target: path.target.as_str().to_owned(),
            steps: path.steps,
        },
        ("wheel", Some(Item::Wheel(wheel))) => Step::Wheel {
            site,
            label: label(wheel.label.as_ref()),
            optional: wheel.optional,
            timeout_ms: wheel.timeout_ms,
            target: wheel.target.as_str().to_owned(),
            dx: wheel.dx,
            dy: wheel.dy,
        },
        ("remove" | "hide", Some(Item::Remove(targets) | Item::Hide(targets))) => Step::Mutate {
            site,
            label: label(targets.label.as_ref()),
            optional: targets.optional,
            timeout_ms: targets.timeout_ms,
            targets: targets
                .targets
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect(),
            hide: name == "hide",
        },
        ("set-attr", Some(Item::SetAttr(set))) => Step::SetAttr {
            site,
            label: label(set.label.as_ref()),
            optional: set.optional,
            timeout_ms: set.timeout_ms,
            target: set.target.as_str().to_owned(),
            name: set.name.clone(),
            value: set.value.as_str().to_owned(),
        },
        ("remove-attr", Some(Item::RemoveAttr(remove))) => Step::RemoveAttr {
            site,
            label: label(remove.label.as_ref()),
            optional: remove.optional,
            timeout_ms: remove.timeout_ms,
            target: remove.target.as_str().to_owned(),
            name: remove.name.clone(),
        },
        ("expect-focused", Some(Item::ExpectFocused(focused))) => Step::ExpectFocused {
            site,
            label: label(focused.label.as_ref()),
            target: focused.target.as_ref().map(|t| t.as_str().to_owned()),
            within: focused.within.as_ref().map(|t| t.as_str().to_owned()),
            none: focused.none,
        },
        ("in-frame", _) => Step::InFrame {
            site,
            label: prop_label(lowering, at),
            optional: prop_bool(lowering, at, "optional"),
            timeout_ms: prop_u64(lowering, at, "timeout-ms"),
            target: lowering
                .forest
                .node(at)
                .arg(0)
                .and_then(Scalar::text)
                .map(str::to_owned)
                .unwrap_or_default(),
            children: children(lowering, at),
        },
        ("expect", Some(Item::Comparison(comparison))) => Step::Expect {
            site,
            label: label(comparison.label.as_ref()),
            actual: comparison.actual.clone(),
            op: comparison.op,
            expected: comparison.expected.clone(),
            tol: comparison.tol.as_ref().map(|tol| tol.as_str().to_owned()),
        },
        ("expect-all-matches", Some(Item::ExpectAllMatches(all))) => Step::ExpectAllMatches {
            site,
            label: label(all.label.as_ref()),
            text: all.text.clone(),
            pattern: all.pattern.clone(),
            op: all.op,
            expected: all.expected.clone(),
            tol: all.tol.as_ref().map(|tol| tol.as_str().to_owned()),
            group: all.group,
            allow_empty: all.allow_empty,
        },
        ("expect-fields", Some(Item::ExpectFields(fields))) => Step::ExpectFields {
            site,
            label: label(fields.label.as_ref()),
            actual: fields.actual.clone(),
            rows: fields
                .fields
                .iter()
                .map(|(name, check)| Row {
                    name: name.clone(),
                    op: check.op,
                    expected: check.expected.clone(),
                    tol: check.tol.as_ref().map(|tol| tol.as_str().to_owned()),
                })
                .collect(),
        },
        ("expect-ordered", Some(Item::ExpectOrdered(ordered))) => Step::ExpectOrdered {
            site,
            label: label(ordered.label.as_ref()),
            list: ordered.list.clone(),
            asc: matches!(ordered.order, Order::Asc),
            strict: ordered.strict,
            key: ordered.key.clone(),
        },
        ("expect-same-set", Some(Item::ExpectSameSet(same))) => Step::ExpectSameSet {
            site,
            label: label(same.label.as_ref()),
            actual: same.actual.clone(),
            expected: same.expected.clone(),
        },
        ("let" | "set", Some(Item::Let(let_) | Item::Set(let_))) => Step::Let {
            site,
            name: let_.name.as_str().to_owned(),
            value: let_.value.clone(),
            secret: let_.secret,
            optional: let_.optional,
            default: let_.default.clone(),
            persist: name == "set",
        },
        ("const-from", Some(Item::ConstFrom(from))) => Step::ConstFrom {
            site,
            label: label(from.label.as_ref()),
            path: from.path.as_str().to_owned(),
            json_path: from.json_path.clone(),
            pattern: from.pattern.clone(),
            group: from.group,
            into: from.r#as.as_str().to_owned(),
        },
        ("read-file", Some(Item::ReadFile(read))) => Step::ReadFile {
            site,
            label: label(read.label.as_ref()),
            path: read.path.as_str().to_owned(),
            format: read.format,
            into: read.r#as.as_str().to_owned(),
        },
        ("glob", Some(Item::Glob(glob))) => Step::Glob {
            site,
            label: label(glob.label.as_ref()),
            pattern: glob.pattern.as_str().to_owned(),
            into: glob.r#as.as_str().to_owned(),
        },
        ("env", Some(Item::EnvRead(read))) => Step::Env {
            site,
            name: read.name.clone(),
            into: read.r#as.as_str().to_owned(),
            optional: read.optional,
            secret: read.secret,
        },
        ("secret", Some(Item::SecretRef(secret))) => Step::Secret {
            site,
            label: label(secret.label.as_ref()),
            reference: secret.reference.as_str().to_owned(),
            into: secret.r#as.as_str().to_owned(),
            timeout_ms: secret.timeout_ms,
        },
        ("provider", Some(Item::ProviderCall(call))) => Step::Provider {
            site,
            label: label(call.label.as_ref()),
            optional: call.optional,
            timeout_ms: call.timeout_ms,
            capture: capture(call.r#as.as_ref()),
            secret: call.secret,
            show: call.show,
            provider: call.provider.as_str().to_owned(),
            op: call.op.as_str().to_owned(),
            inputs: call
                .inputs
                .as_ref()
                .map(|inputs| {
                    inputs
                        .iter()
                        .map(|(key, input)| (key.clone(), input.value.clone()))
                        .collect()
                })
                .unwrap_or_default(),
        },
        ("print", Some(Item::Print(print))) => Step::Print {
            site,
            label: label(print.label.as_ref()),
            value: print.value.as_str().to_owned(),
        },
        ("close-page", _) => Step::ClosePage {
            site,
            name: name_arg(lowering).unwrap_or_default(),
        },
        ("http", Some(Item::Http(http))) => Step::Http {
            site,
            label: label(http.label.as_ref()),
            optional: http.optional,
            timeout_ms: http.timeout_ms,
            capture: capture(http.r#as.as_ref()),
            secret: http.secret,
            show: http.show,
            method: http.method.member().to_owned(),
            url: http.url.as_str().to_owned(),
            body: http.body.as_ref().map(|body| body.as_str().to_owned()),
            body_file: http.body_file.as_ref().map(|path| path.as_str().to_owned()),
            headers: http
                .headers
                .as_ref()
                .map(|headers| {
                    headers
                        .iter()
                        .map(|(name, header)| (name.clone(), header.value.as_str().to_owned()))
                        .collect()
                })
                .unwrap_or_default(),
            any_status: http.capture,
            save_body: http.save_body,
            manual_redirect: matches!(http.redirect, webprobe_kdl::types::Redirect::Manual),
        },
        ("fetch", Some(Item::Fetch(fetch))) => Step::Fetch {
            site,
            label: label(fetch.label.as_ref()),
            timeout_ms: fetch.timeout_ms,
            url: fetch.url.as_str().to_owned(),
            headers: fetch
                .headers
                .as_ref()
                .map(|headers| {
                    headers
                        .iter()
                        .map(|(name, header)| (name.clone(), header.value.as_str().to_owned()))
                        .collect()
                })
                .unwrap_or_default(),
            // A ceiling above the plan's was refused above; the clamp
            // keeps a refused document from ever running uncapped.
            max_bytes: fetch
                .max_bytes
                .unwrap_or(crate::policy::FETCH_MAX_BYTES_DEFAULT)
                .min(crate::policy::FETCH_MAX_BYTES_CEILING),
            into: fetch.r#as.as_str().to_owned(),
        },
        ("expect-no-request", _) => Step::NoRequest {
            site,
            label: prop_label(lowering, at),
            pattern: lowering
                .forest
                .node(at)
                .arg(0)
                .and_then(Scalar::text)
                .map(str::to_owned)
                .unwrap_or_default(),
            method: prop_text(lowering.forest.node(at), "method"),
            kind: prop_text(lowering.forest.node(at), "type"),
            within_ms: prop_u64(lowering, at, "within-ms").unwrap_or(NO_REQUEST_WINDOW_MS),
            children: children(lowering, at),
        },
        ("navigation", _) => Step::Navigation {
            site,
            label: prop_label(lowering, at),
            optional: prop_bool(lowering, at, "optional"),
            timeout_ms: prop_u64(lowering, at, "timeout-ms"),
            capture: prop_text(lowering.forest.node(at), "as"),
            secret: prop_bool(lowering, at, "secret"),
            show: show_of_node(lowering, at),
            pattern: lowering
                .forest
                .node(at)
                .arg(0)
                .and_then(Scalar::text)
                .map(str::to_owned)
                .unwrap_or_default(),
            children: children(lowering, at),
        },
        ("response", _) => Step::Response {
            site,
            label: prop_label(lowering, at),
            optional: prop_bool(lowering, at, "optional"),
            timeout_ms: prop_u64(lowering, at, "timeout-ms"),
            capture: prop_text(lowering.forest.node(at), "as"),
            secret: prop_bool(lowering, at, "secret"),
            show: show_of_node(lowering, at),
            pattern: lowering
                .forest
                .node(at)
                .arg(0)
                .and_then(Scalar::text)
                .map(str::to_owned)
                .unwrap_or_default(),
            method: prop_text(lowering.forest.node(at), "method"),
            children: children(lowering, at),
        },
        ("storage", Some(Item::StorageRead(read))) => Step::StorageRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            area: read.area.member().to_owned(),
        },
        ("cookies", Some(Item::CookiesRead(read))) => Step::CookiesRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            name: read.name.clone(),
            url: read.url.as_ref().map(|url| url.as_str().to_owned()),
            save: read.save.as_ref().map(|path| path.as_str().to_owned()),
        },
        ("console", Some(Item::ConsoleRead(read))) => Step::ConsoleRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            level: read.level,
            pattern: read.pattern.clone(),
        },
        ("set-cookie", Some(Item::SetCookie(set))) => Step::SetCookie {
            site,
            label: label(set.label.as_ref()),
            name: set.name.clone(),
            value: set.value.as_str().to_owned(),
            url: set.url.as_ref().map(|url| url.as_str().to_owned()),
            domain: set.domain.clone(),
            path: set.path.clone(),
            secure: set.secure,
            http_only: set.http_only,
            same_site: set.same_site.map(|same| same.member().to_owned()),
        },
        ("load-cookies", Some(Item::LoadCookies(load))) => Step::LoadCookies {
            site,
            label: label(load.label.as_ref()),
            path: load.path.as_str().to_owned(),
        },
        ("clear-cookies", Some(Item::ClearCookies(clear))) => Step::ClearCookies {
            site,
            label: label(clear.label.as_ref()),
            name: clear.name.clone(),
        },
        ("extra-headers", Some(Item::ExtraHeaders(extra))) => Step::ExtraHeaders {
            site,
            label: label(extra.label.as_ref()),
            headers: extra
                .headers
                .iter()
                .map(|(name, header)| (name.clone(), header.value.as_str().to_owned()))
                .collect(),
        },
        ("route", Some(Item::Route(route))) => Step::Route {
            site,
            label: label(route.label.as_ref()),
            pattern: route.pattern.as_str().to_owned(),
            action: route.action.member().to_owned(),
            status: route.status,
            body_file: route
                .body_file
                .as_ref()
                .map(|path| path.as_str().to_owned()),
            body: route.body.as_ref().map(|body| body.as_str().to_owned()),
            content_type: route.content_type.clone(),
            method: route
                .method
                .as_ref()
                .map(|method| method.member().to_owned()),
        },
        ("viewport", Some(Item::Viewport(viewport))) => Step::Viewport {
            site,
            label: label(viewport.label.as_ref()),
            width: value_expr(&viewport.width),
            height: value_expr(&viewport.height),
            dpr: viewport.dpr.as_ref().map(|dpr| dpr.as_str().to_owned()),
        },
        ("emulate", Some(Item::Emulate(emulate))) => Step::Emulate {
            site,
            label: label(emulate.label.as_ref()),
            color_scheme: emulate.color_scheme.as_ref().map(expr_text),
            reduced_motion: emulate.reduced_motion.as_ref().map(expr_text),
            media: emulate.media.as_ref().map(expr_text),
            touch: emulate.touch,
            javascript: emulate.javascript,
            locale: emulate.locale.clone(),
            timezone: emulate.timezone.clone(),
            text_zoom: emulate.text_zoom,
        },
        ("download", _) => Step::Download {
            site,
            label: prop_label(lowering, at),
            optional: prop_bool(lowering, at, "optional"),
            timeout_ms: prop_u64(lowering, at, "timeout-ms"),
            capture: prop_text(lowering.forest.node(at), "as"),
            secret: prop_bool(lowering, at, "secret"),
            show: show_of_node(lowering, at),
            children: children(lowering, at),
        },
        ("popup", _) => Step::Popup {
            site,
            label: prop_label(lowering, at),
            timeout_ms: prop_u64(lowering, at, "timeout-ms"),
            name: name_arg(lowering).unwrap_or_default(),
            children: children(lowering, at),
        },
        ("group", _) => Step::Group {
            site,
            label: prop_label(lowering, at),
            children: children(lowering, at),
        },
        ("if", _) => {
            let (then, otherwise) = partition_else(lowering, at);
            Step::If {
                site,
                when: raw_cond(lowering, at),
                then,
                otherwise,
            }
        }
        ("each", _) => {
            let node_each = lowering.forest.node(at);
            Step::Each {
                site,
                list: node_each.arg(0).map(value_of).unwrap_or(Value::Null),
                item: prop_text(node_each, "as").unwrap_or_default(),
                index: prop_text(node_each, "index"),
                limit: node_each
                    .prop("limit")
                    .and_then(Scalar::number)
                    .unwrap_or(0),
                elide: prop_text(node_each, "overflow").as_deref() == Some("elide"),
                children: children(lowering, at),
            }
        }
        ("repeat", _) => {
            let node_repeat = lowering.forest.node(at);
            let until = node_repeat.children.iter().find_map(|child| {
                until_cond(
                    lowering,
                    At {
                        doc: at.doc,
                        node: *child,
                    },
                )
            });
            Step::Repeat {
                site,
                times: node_repeat.arg(0).and_then(Scalar::number).unwrap_or(0),
                index: prop_text(node_repeat, "index"),
                until,
                children: children(lowering, at),
            }
        }
        ("matrix", _) => {
            let node_matrix = lowering.forest.node(at);
            let mut axes = Vec::new();
            for child in &node_matrix.children {
                let axis = lowering.forest.node(At {
                    doc: at.doc,
                    node: *child,
                });
                if axis.name != "axis" {
                    continue;
                }
                axes.push(Axis {
                    site: axis.site.clone(),
                    from: axis.prop("from").and_then(Scalar::text).map(str::to_owned),
                    name: axis
                        .arg(0)
                        .and_then(Scalar::text)
                        .unwrap_or_default()
                        .to_owned(),
                    values: axis.args.iter().skip(1).map(spelled).collect(),
                });
            }
            Step::Matrix {
                site,
                label: prop_label(lowering, at),
                axes,
                children: children(lowering, at),
            }
        }
        ("screenshot", Some(Item::Screenshot(shot))) => Step::Screenshot {
            site,
            label: label(shot.label.as_ref()),
            optional: shot.optional,
            timeout_ms: shot.timeout_ms,
            capture: capture(shot.r#as.as_ref()),
            secret: shot.secret,
            show: shot.show,
            scope: shot.scope.map(|scope| match scope {
                webprobe_kdl::types::ShotScope::Viewport => "viewport".to_owned(),
                webprobe_kdl::types::ShotScope::Full => "full".to_owned(),
            }),
            target: shot
                .target
                .as_ref()
                .map(|target| target.as_str().to_owned()),
            rect: shot.rect.as_ref().map(|rect| {
                (
                    value_expr(&rect.x),
                    value_expr(&rect.y),
                    value_expr(&rect.width),
                    value_expr(&rect.height),
                )
            }),
            mask: shot
                .mask
                .as_ref()
                .map(|mask| {
                    mask.iter()
                        .map(|locator| locator.as_str().to_owned())
                        .collect()
                })
                .unwrap_or_default(),
            animations: match shot.animations {
                webprobe_kdl::types::ShotAnimations::Enabled => "enabled".to_owned(),
                webprobe_kdl::types::ShotAnimations::Disabled => "disabled".to_owned(),
            },
        },
        ("pixels", Some(Item::Pixels(pixels))) => Step::Pixels {
            site,
            label: label(pixels.label.as_ref()),
            optional: pixels.optional,
            timeout_ms: pixels.timeout_ms,
            capture: capture(pixels.r#as.as_ref()),
            secret: pixels.secret,
            show: pixels.show,
            image: value_expr(&pixels.image),
            op: match pixels.op {
                webprobe_kdl::types::PixelOp::Sample => "sample".to_owned(),
                webprobe_kdl::types::PixelOp::Contrast => "contrast".to_owned(),
                webprobe_kdl::types::PixelOp::Dominant => "dominant".to_owned(),
                webprobe_kdl::types::PixelOp::Luminance => "luminance".to_owned(),
            },
            fg: pixels.fg.clone(),
            bg: pixels.bg.clone(),
            at: pixels.at.clone(),
        },
        ("eval", Some(Item::Eval(eval))) => Step::Eval {
            site,
            label: label(eval.label.as_ref()),
            optional: eval.optional,
            timeout_ms: eval.timeout_ms,
            capture: capture(eval.r#as.as_ref()),
            save: eval.save,
            secret: eval.secret,
            show: eval.show,
            script: eval.script.as_str().to_owned(),
            reason: eval.reason.clone(),
        },
        ("init-script", Some(Item::InitScript(script))) => Step::InitScript {
            site,
            script: script.script.as_ref().map(|text| text.as_str().to_owned()),
            file: script.file.as_ref().map(|file| file.as_str().to_owned()),
            reason: script.reason.clone(),
        },
        _ => unimplemented(None),
    }
}

/// The `until` comparison of one child node, when it is one. The
/// child binds into its parent's field, so it carries no typed item of
/// its own and is read from its raw arguments.
fn until_cond(lowering: &Lowering<'_, '_>, at: At) -> Option<Cond> {
    let node = lowering.forest.node(at);
    if node.name != "until" {
        return None;
    }
    let op = node.arg(1).and_then(Scalar::text).and_then(op_of)?;
    Some(Cond {
        site: node.site.clone(),
        actual: node.arg(0).map(value_of).unwrap_or(Value::Null),
        op,
        expected: node.arg(2).map(value_of).unwrap_or(Value::Null),
        tol: node
            .prop("tol")
            .map(|scalar| match scalar {
                Scalar::String(text) => text.clone(),
                Scalar::Number(spelled) => spelled.clone(),
                Scalar::Bool(flag) => flag.to_string(),
                Scalar::Null => "null".to_owned(),
            })
            .filter(|tol| !tol.is_empty()),
        label: prop_label(lowering, at),
    })
}

/// An `if` node's comparison, read from its raw arguments: the node is
/// a container, so the reading types it without an item.
fn raw_cond(lowering: &Lowering<'_, '_>, at: At) -> Cond {
    let node = lowering.forest.node(at);
    let op = node
        .arg(1)
        .and_then(Scalar::text)
        .and_then(op_of)
        .unwrap_or(Op::Eq);
    Cond {
        site: node.site.clone(),
        actual: node.arg(0).map(value_of).unwrap_or(Value::Null),
        op,
        expected: node.arg(2).map(value_of).unwrap_or(Value::Null),
        tol: node
            .prop("tol")
            .map(|scalar| match scalar {
                Scalar::String(text) => text.clone(),
                Scalar::Number(spelled) => spelled.clone(),
                Scalar::Bool(flag) => flag.to_string(),
                Scalar::Null => "null".to_owned(),
            })
            .filter(|tol| !tol.is_empty()),
        label: prop_label(lowering, at),
    }
}

/// An `if` node's then branch and its `else` branch, the `else` node
/// itself left out of both.
fn partition_else(lowering: &Lowering<'_, '_>, at: At) -> (Vec<Step>, Vec<Step>) {
    let node = lowering.forest.node(at);
    let mut then = Vec::new();
    let mut otherwise = Vec::new();
    for child in &node.children {
        let child_at = At {
            doc: at.doc,
            node: *child,
        };
        let child_node = lowering.forest.node(child_at);
        if child_node.name == "else" {
            for inner in &child_node.children {
                child_of(
                    lowering,
                    At {
                        doc: at.doc,
                        node: *inner,
                    },
                    &mut otherwise,
                );
            }
        } else {
            child_of(lowering, child_at, &mut then);
        }
    }
    (then, otherwise)
}

/// One raw scalar as a document value.
fn value_of(scalar: &Scalar) -> Value {
    match scalar {
        Scalar::String(text) => Value::String(text.clone()),
        Scalar::Number(spelled) => Value::Number(spelled.clone()),
        Scalar::Bool(flag) => Value::Bool(*flag),
        Scalar::Null => Value::Null,
    }
}

/// One raw scalar as a cell coordinate spells it.
fn spelled(scalar: &Scalar) -> String {
    match scalar {
        Scalar::String(text) => text.clone(),
        Scalar::Number(spelled) => spelled.clone(),
        Scalar::Bool(flag) => flag.to_string(),
        Scalar::Null => "null".to_owned(),
    }
}

/// A node's property as text.
fn prop_text(node: &crate::tree::Node<'_>, name: &str) -> Option<String> {
    node.prop(name).and_then(Scalar::text).map(str::to_owned)
}

/// A node's `label` property.
fn prop_label(lowering: &Lowering<'_, '_>, at: At) -> Option<String> {
    prop_text(lowering.forest.node(at), "label")
}

/// A node's `optional` property, absent meaning false.
fn prop_bool(lowering: &Lowering<'_, '_>, at: At, name: &str) -> bool {
    matches!(
        lowering.forest.node(at).prop(name),
        Some(Scalar::Bool(true))
    )
}

/// A node's whole-number property.
fn prop_u64(lowering: &Lowering<'_, '_>, at: At, name: &str) -> Option<u64> {
    lowering.forest.node(at).prop(name).and_then(Scalar::number)
}

/// The comparison operator a document spells.
fn op_of(spelled: &str) -> Option<Op> {
    Op::MEMBERS
        .iter()
        .find(|(word, _)| *word == spelled)
        .map(|(_, op)| *op)
}

/// The child steps of a container node, includes expanded. The child
/// names the totality table calls structural are fields of their
/// parents, never steps of their own, and [`child_of`] skips them.
fn children(lowering: &Lowering<'_, '_>, at: At) -> Vec<Step> {
    let mut built = Vec::new();
    for child in lowering.forest.node(at).children.clone() {
        child_of(
            lowering,
            At {
                doc: at.doc,
                node: child,
            },
            &mut built,
        );
    }
    built
}

/// The context's own `service-workers` policy, from its typed child;
/// the lowering has refused anything but one per context before pages.
fn service_workers(lowering: &Lowering<'_, '_>, at: At) -> Option<ServiceWorkers> {
    for child in lowering.forest.node(at).children.clone() {
        let child_at = At {
            doc: at.doc,
            node: child,
        };
        if lowering.forest.node(child_at).name == "service-workers"
            && let Some(Item::SwPolicy(policy)) = lowering.forest.node(child_at).item
        {
            return Some(policy.policy);
        }
    }
    None
}

/// The context's own `identity`, from its typed child; the lowering
/// has refused a second one in the context.
fn identity(lowering: &Lowering<'_, '_>, at: At) -> Option<IdentityRecord> {
    for child in lowering.forest.node(at).children.clone() {
        let child_at = At {
            doc: at.doc,
            node: child,
        };
        if let Some(Item::Identity(identity)) = lowering.forest.node(child_at).item {
            return Some(IdentityRecord {
                user_agent: identity.user_agent.clone(),
                accept_language: identity.accept_language.clone(),
            });
        }
    }
    None
}

/// The name a `credentials=` value references, when it is exactly one
/// `${NAME}` and nothing else.
pub(crate) fn credential_name(value: &str) -> Option<String> {
    let inner = value.strip_prefix("${")?.strip_suffix('}')?;
    let named = !inner.is_empty()
        && inner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    named.then(|| inner.to_owned())
}

fn label(label: Option<&webprobe_kdl::types::Label>) -> Option<String> {
    label.map(|label| label.as_str().to_owned())
}

fn capture(capture: Option<&webprobe_kdl::types::VarName>) -> Option<String> {
    capture.map(|name| name.as_str().to_owned())
}

/// One scalar value expression as the document spelled it; a template
/// resolves at run time, a literal is itself.
fn value_expr(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(spelled) => crate::tree::plain_number(spelled),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".to_owned(),
        _ => String::new(),
    }
}

/// An emulation union's spelling: a var's template, or a literal member.
trait ExprSpelling {
    fn spelled(&self) -> String;
}

macro_rules! expr_spelling {
    ($name:ident) => {
        impl ExprSpelling for webprobe_kdl::types::$name {
            fn spelled(&self) -> String {
                match self {
                    webprobe_kdl::types::$name::Var(template) => template.as_str().to_owned(),
                    webprobe_kdl::types::$name::Literal(member) => member.member().to_owned(),
                }
            }
        }
    };
}

expr_spelling!(ColorSchemeExpr);
expr_spelling!(ReducedMotionExpr);
expr_spelling!(MediaExpr);

fn expr_text<T: ExprSpelling>(expr: &T) -> String {
    expr.spelled()
}

/// A raw node's `show` property, its default `none`.
fn show_of_node(lowering: &Lowering<'_, '_>, at: At) -> Show {
    lowering
        .forest
        .node(at)
        .prop("show")
        .and_then(Scalar::text)
        .and_then(|spelled| {
            Show::MEMBERS
                .iter()
                .find(|(word, _)| *word == spelled)
                .map(|(_, member)| *member)
        })
        .unwrap_or(Show::None)
}
