//! Lowering a typed reading into a validated plan.

mod loops;
mod paths;
mod scope;
mod steps;

use std::path::Path;

use webprobe_kdl::{Item, Reading, TypedItem};

use crate::capability::{Capabilities, Capability, Declaration, Support};
use crate::class::{self, Class, ClassSource, Need};
use crate::fs::HostFs;
use crate::policy::{INCLUDE_MAX_DEPTH, WAIT_CAP_CEILING_MS, WAIT_CAP_DEFAULT_MS};
use crate::program::{Guards, Program, Serve};
use crate::refusal::{Code, Refusal, Refusals, Site};
use crate::tree::{At, Forest, Scalar};

/// What a document declared it is for: the header's `purpose`, `check`
/// unless written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Purpose {
    /// The document judges: it needs a check site, and a run an executed
    /// check.
    #[default]
    Check,
    /// The document captures: it needs a required capture site, and a
    /// run an executed required capture, whatever checks ran.
    Extract,
}

impl From<webprobe_kdl::types::PurposeKind> for Purpose {
    fn from(kind: webprobe_kdl::types::PurposeKind) -> Self {
        match kind {
            webprobe_kdl::types::PurposeKind::Check => Purpose::Check,
            webprobe_kdl::types::PurposeKind::Extract => Purpose::Extract,
        }
    }
}

impl Purpose {
    /// The purpose as the document spells it.
    pub fn spelling(self) -> &'static str {
        match self {
            Purpose::Check => "check",
            Purpose::Extract => "extract",
        }
    }
}

/// A document the plan accepted, with the facts the verdict reports.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Plan {
    class: Class,
    class_source: ClassSource,
    class_site: Option<Site>,
    wait_cap_ms: u64,
    check_sites: usize,
    capture_sites: usize,
    purpose: Purpose,
    imports: usize,
    imported: Vec<String>,
    reserve: Option<ReserveDecl>,
    client_cert: bool,
    run_timeout_ms: Option<u64>,
    loop_iterations: u64,
    program: Program,
}

/// A document's declared `reserve` header, exactly as the document
/// wrote it. Unit conversion (a `cores` spelling to millicores) stays
/// with the caller; the plan never converts units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveDecl {
    /// The header item's site.
    pub site: Site,
    pub memory_mib: Option<u64>,
    /// The `cores` value as the document spelled it.
    pub cores: Option<String>,
}

impl Plan {
    /// The class the run uses.
    pub fn class(&self) -> Class {
        self.class
    }

    pub fn class_source(&self) -> ClassSource {
        self.class_source
    }

    /// The effective cap on a `wait-at-least`.
    pub fn wait_cap_ms(&self) -> u64 {
        self.wait_cap_ms
    }

    /// The `timeout run-ms` whole-run deadline, when the document
    /// declared one.
    pub fn run_timeout_ms(&self) -> Option<u64> {
        self.run_timeout_ms
    }

    /// Check sites after includes are expanded and both branches of every
    /// `if` are counted.
    pub fn check_sites(&self) -> usize {
        self.check_sites
    }

    /// Required capture sites after includes are expanded and both
    /// branches of every `if` are counted: a read with `as=`, a
    /// `download`, a `screenshot as=` and an `http save-body=#true`,
    /// none of them `optional`.
    pub fn capture_sites(&self) -> usize {
        self.capture_sites
    }

    /// What the document declared it is for.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    pub fn imports(&self) -> usize {
        self.imports
    }

    /// The paths of the imported documents, as the reader named them.
    pub fn imported(&self) -> &[String] {
        &self.imported
    }

    /// The site of the document's `class` declaration, when it made one.
    pub fn class_site(&self) -> Option<&Site> {
        self.class_site.as_ref()
    }

    /// The declared `reserve` header, or none.
    pub fn reservation(&self) -> Option<&ReserveDecl> {
        self.reserve.as_ref()
    }

    /// Whether a context the run reaches presents a client certificate.
    pub fn client_cert(&self) -> bool {
        self.client_cert
    }

    /// The worst-case iteration count of the document's nested loops:
    /// the largest product of loop bounds along one nesting path, 1
    /// when the document has no loop.
    pub fn loop_iterations(&self) -> u64 {
        self.loop_iterations
    }

    /// The executable program of the document.
    pub fn program(&self) -> &Program {
        &self.program
    }
}

/// The probe's `serve` records, roots and commands resolved under the
/// document root, in header order; a form that does not resolve is
/// refused here. Two serves of one root or command derive one port at
/// run time.
fn serve_roots(lowering: &mut Lowering<'_, '_>, root: &Path, header: &Header) -> Vec<Serve> {
    let mut serves = Vec::new();
    for serve in &header.serves {
        let site = lowering.forest.node(serve.at).site.clone();
        let (dir, command) = match (&serve.dir, &serve.command) {
            (Some(_), Some(_)) | (None, None) => {
                let which = match (&serve.dir, &serve.command) {
                    (Some(_), Some(_)) => "both",
                    _ => "neither",
                };
                lowering.refuse(
                    Code::ServeForm,
                    serve.at,
                    format!(
                        "`serve as={}` names {which} of `dir` and `command`; exactly one belongs \
                         there",
                        serve.name
                    ),
                );
                continue;
            }
            (Some(dir), None) => {
                let joined = root.join(dir);
                match lowering.fs.canonicalize(&joined) {
                    Some(real) if lowering.fs.is_dir(&real) => (Some(real), None),
                    _ => {
                        lowering.refuse(
                            Code::ServeDirMissing,
                            serve.at,
                            format!(
                                "`serve {dir}` does not resolve to a directory under the document root {}",
                                root.display()
                            ),
                        );
                        continue;
                    }
                }
            }
            (None, Some(command)) => {
                let resolved = match paths::contained(lowering.fs, root, &root.join(command)) {
                    Ok(real) => real,
                    Err(why) => {
                        lowering.refuse(
                            Code::PathEscapesRoot,
                            serve.at,
                            format!("`serve command={command:?}` {why}"),
                        );
                        continue;
                    }
                };
                if !lowering.fs.is_executable(&resolved) {
                    lowering.refuse(
                        Code::ServeCommandMissing,
                        serve.at,
                        format!(
                            "`serve command={command}` does not resolve to an executable under the document root {}",
                            root.display()
                        ),
                    );
                    continue;
                }
                (None, Some(resolved))
            }
        };
        serves.push(Serve {
            site,
            name: serve.name.clone(),
            dir,
            command,
            health: serve.health.clone(),
            csp: serve.csp.clone(),
        });
    }
    serves
}

/// Why lowering produced no plan.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum LowerError {
    /// The document breaks plan rules; every refusal is listed.
    Refused(Vec<Refusal>),
    /// The reading and the document text disagree: a broken contract
    /// underneath the document, never a verdict about it.
    Inconsistent(String),
}

/// Lower a reading that kdlith accepted. `root` is the document root the
/// document is anchored in; imports and host paths must stay under it, as `fs`
/// resolves them, and `serve` forms resolve through `fs` too. `light`
/// is the light class's capability declaration, consulted only when the
/// effective class is light. `command_line` is the class the command
/// line declared: it raises a light document to full, and a value that
/// would lower a declared class is refused. `engine` is the engine the
/// command line selected besides the class (`--engine firefox`,
/// `--engine webkit`): its spelling and capability declaration, `None`
/// for the default chromium engine.
pub fn lower(
    reading: &Reading<Item>,
    root: &Path,
    fs: &dyn HostFs,
    light: &Declaration,
    command_line: Option<Class>,
    engine: Option<(&str, &Declaration)>,
) -> Result<Plan, LowerError> {
    lower_document(reading, root, fs, light, command_line, engine, false)
}

/// Lower one session segment: the same rules as a document, except a
/// segment may execute no check at all — setup segments are the normal
/// session shape, and vacuity is judged over the session, not the
/// segment — and a named context is always a second one beside the
/// session's persistent default.
pub fn lower_segment(
    reading: &Reading<Item>,
    root: &Path,
    fs: &dyn HostFs,
    light: &Declaration,
    command_line: Option<Class>,
) -> Result<Plan, LowerError> {
    lower_document(reading, root, fs, light, command_line, None, true)
}

fn lower_document(
    reading: &Reading<Item>,
    root: &Path,
    fs: &dyn HostFs,
    light: &Declaration,
    command_line: Option<Class>,
    engine: Option<(&str, &Declaration)>,
    segment: bool,
) -> Result<Plan, LowerError> {
    // A whole document refuses its own vacuity; a segment never does.
    let refuse_vacuous = !segment;
    if reading.failed() {
        return Err(LowerError::Inconsistent(
            "lowering needs a reading that did not fail".to_owned(),
        ));
    }
    let forest = Forest::build(reading).map_err(LowerError::Inconsistent)?;
    if forest.docs.is_empty() {
        return Err(LowerError::Inconsistent(
            "the reading holds no document".to_owned(),
        ));
    }
    let mut lowering = Lowering {
        forest: &forest,
        reading,
        fs,
        refusals: Refusals::default(),
        segment,
    };
    for (site, left) in forest.docs.iter().flat_map(|doc| &doc.cut) {
        lowering.refusals.push(
            Code::ValueCutByComment,
            site,
            format!("`//` begins a comment, so the value here is only `{left}`: quote it"),
        );
    }
    let mut header = lowering.header();
    if let Some(class) = command_line {
        // Raising a light document to full is the supported way to run
        // it on the rendering backend; lowering a declared full one is
        // the silent weakening the refusal exists for.
        let lowers = header.class == Class::Full && class == Class::Light;
        if header.class_source == ClassSource::Declared && lowers {
            if let Some(site) = header.class_site.clone() {
                lowering.refusals.push(
                    Code::ClassConflict,
                    &site,
                    "the document declares class full and the command line names light".to_owned(),
                );
            }
        } else {
            header.class = class;
            header.class_source = ClassSource::CommandLine;
        }
    }
    let imports = paths::check(&mut lowering, root);
    let serves = serve_roots(&mut lowering, root, &header);
    lowering.structure();
    let expanded = lowering.expand()?;
    lowering.axes(&expanded);
    let loop_iterations = loops::check(&mut lowering)?;
    lowering.classes(&header, &expanded, light);
    lowering.engines(&header, &expanded, engine);
    lowering.forbidden(&header, &expanded);
    lowering.allow_hosts(&header);
    steps::check(&mut lowering, &header);
    scope::check(&mut lowering)?;
    let check_sites = expanded
        .iter()
        .filter(|at| is_check_site(&forest, **at))
        .count();
    let capture_sites = expanded
        .iter()
        .filter(|at| is_capture_site(&forest, **at))
        .count();
    let client_cert = expanded
        .iter()
        .any(|at| matches!(forest.node(*at).item, Some(Item::ClientCert(_))));
    // The purpose names what a document must hold to claim anything:
    // a check site, or under `purpose extract` a required capture site.
    let vacuous = match header.purpose {
        Purpose::Check => check_sites == 0,
        Purpose::Extract => capture_sites == 0,
    };
    if refuse_vacuous && vacuous {
        let entry = &forest.docs[0];
        let site = match lowering.probe() {
            Some(probe) => forest.node(probe).site.clone(),
            None => entry.nodes.first().map_or_else(
                || crate::refusal::Site::new(&entry.path, 1, 1),
                |node| node.site.clone(),
            ),
        };
        let (code, message) = match header.purpose {
            _ if entry.nodes.is_empty() => (
                Code::StaticVacuous,
                "the document is empty; it is read from standard input, as in `webprobe run < page.kdl`",
            ),
            Purpose::Check => (
                Code::StaticVacuous,
                "the document has no check site after expansion, so no run of it can pass",
            ),
            Purpose::Extract => (
                Code::ExtractNoCapture,
                "`purpose extract` needs a required capture site after expansion (a read with \
                 `as=`, a `list` with `append-to=`, a `download`, a `screenshot as=`, an `http save-body=#true`, none of them \
                 `optional`), so no run of it can capture anything",
            ),
        };
        lowering.refusals.push(code, &site, message.to_owned());
    }
    if !lowering.refusals.is_empty() {
        return Err(LowerError::Refused(lowering.refusals.into_sorted()));
    }
    let mut program = crate::program::build(
        &lowering,
        header.base.clone(),
        serves,
        header.guards,
        header.har,
        header.step_timeout_ms,
        header.capture_storage,
    );
    program.allow_hosts = header
        .allow_hosts
        .iter()
        .map(|(_, text)| text.clone())
        .collect();
    Ok(Plan {
        class: header.class,
        class_source: header.class_source,
        class_site: header.class_site,
        wait_cap_ms: header.wait_cap_ms,
        check_sites,
        capture_sites,
        purpose: header.purpose,
        imports,
        imported: forest
            .docs
            .iter()
            .skip(1)
            .map(|doc| doc.path.clone())
            .collect(),
        reserve: header.reserve,
        client_cert,
        run_timeout_ms: header.run_timeout_ms,
        loop_iterations,
        program,
    })
}

/// The items a vetting host's policy denies a document. Each `true`
/// refuses every item it names as `policy-denied`, wherever it is
/// written, imported documents included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Deny {
    /// Every item that names a host path: the host reads, the files a
    /// step delivers, `cookies save=`, client certificates, extensions
    /// and profiles.
    pub host_paths: bool,
    pub serve: bool,
    pub import: bool,
    /// `eval` and `init-script`.
    pub eval: bool,
    /// `har #true`.
    pub har: bool,
    /// Every item whose path the host's filesystem would judge: each
    /// `import`, `serve` and item that names a host path, because that
    /// filesystem does not resolve links and so cannot judge where a
    /// path really leads.
    pub unlinked: bool,
}

/// The refusals `deny` makes of a reading kdlith accepted, sorted; none
/// when it denies nothing.
pub fn denied(reading: &Reading<Item>, deny: Deny) -> Result<Vec<Refusal>, LowerError> {
    if deny == Deny::default() {
        return Ok(Vec::new());
    }
    if reading.failed() {
        return Err(LowerError::Inconsistent(
            "a policy needs a reading that did not fail".to_owned(),
        ));
    }
    let forest = Forest::build(reading).map_err(LowerError::Inconsistent)?;
    let mut refusals = Refusals::default();
    for doc in &forest.docs {
        for node in &doc.nodes {
            let name = node.name.as_str();
            let har = !matches!(node.arg(0), Some(Scalar::Bool(false)));
            let host_path = node
                .item
                .is_some_and(|item| !paths::written(item).is_empty());
            if deny.unlinked {
                let what = match name {
                    "import" if !deny.import => Some("imports need"),
                    "serve" if !deny.serve => Some("a served directory needs"),
                    "import" | "serve" => None,
                    _ if host_path && !deny.host_paths => Some("host paths need"),
                    _ => None,
                };
                if let Some(what) = what {
                    refusals.push(
                        Code::PolicyDenied,
                        &node.site,
                        format!(
                            "`{name}` is denied by the vetting host's policy: {what} a host \
                             filesystem that resolves links"
                        ),
                    );
                    continue;
                }
            }
            let hit = (deny.serve && name == "serve")
                || (deny.import && name == "import")
                || (deny.eval && (name == "eval" || name == "init-script"))
                || (deny.har && name == "har" && har)
                || (deny.host_paths && host_path);
            if hit {
                refusals.push(
                    Code::PolicyDenied,
                    &node.site,
                    format!("`{name}` is denied by the vetting host's policy"),
                );
            }
        }
    }
    Ok(refusals.into_sorted())
}

/// One `serve` header record as the document wrote it.
pub(crate) struct HeaderServe {
    pub(crate) at: At,
    pub(crate) dir: Option<String>,
    pub(crate) command: Option<String>,
    pub(crate) health: Option<String>,
    pub(crate) name: String,
    pub(crate) csp: Option<String>,
}

/// The header facts later passes read.
pub(crate) struct Header {
    pub(crate) class: Class,
    pub(crate) class_source: ClassSource,
    /// The site of the `class` declaration, when the document made one.
    pub(crate) class_site: Option<Site>,
    /// What the document is for: the header's `purpose`, `check` unless
    /// written.
    pub(crate) purpose: Purpose,
    pub(crate) wait_cap_ms: u64,
    /// The `timeout run-ms` whole-run deadline, when declared.
    pub(crate) run_timeout_ms: Option<u64>,
    /// The `timeout step-ms` default bound of a browser or `http` step
    /// that names no `timeout-ms` of its own, when declared.
    pub(crate) step_timeout_ms: Option<u64>,
    pub(crate) reserve: Option<ReserveDecl>,
    pub(crate) serves: Vec<HeaderServe>,
    pub(crate) has_base: bool,
    pub(crate) base: Option<String>,
    pub(crate) guards: Guards,
    /// The `har` header's opt-in capture.
    pub(crate) har: bool,
    /// The `allow-hosts` entries as written, each with its node.
    pub(crate) allow_hosts: Vec<(At, String)>,
    /// The `capture-storage` header, `inline` unless written.
    pub(crate) capture_storage: crate::program::CaptureStorage,
    pub(crate) forbid_eval: bool,
    pub(crate) forbid_duration_waits: bool,
    pub(crate) forbid_optional: bool,
}
pub(crate) struct Lowering<'f, 'r> {
    pub(crate) forest: &'f Forest<'r>,
    pub(crate) reading: &'r Reading<Item>,
    /// The host filesystem every containment and `serve` check reads.
    pub(crate) fs: &'f dyn HostFs,
    pub(crate) refusals: Refusals,
    /// A session segment, not a whole document: a named context here is
    /// always a second one beside the session's persistent default, so
    /// the class judgement gates it on multi-browser-context; a
    /// one-shot document's contexts stay sequential and ungated.
    pub(crate) segment: bool,
}

/// Header items a probe may write at most once.
const SINGLE_HEADERS: &[&str] = &[
    "class",
    "purpose",
    "capture-storage",
    "wait-cap",
    "base",
    "root",
    "guard",
    "timeout",
    "reserve",
    "har",
];

impl<'r> Lowering<'_, 'r> {
    /// The entry document's probe, when it has exactly one.
    pub(crate) fn probe(&self) -> Option<At> {
        let entry = &self.forest.docs[0];
        let mut probes = entry
            .roots
            .iter()
            .filter(|at| entry.nodes[**at].name == "probe");
        let first = probes.next()?;
        Some(At {
            doc: 0,
            node: *first,
        })
    }

    pub(crate) fn refuse(&mut self, code: Code, at: At, message: String) {
        let site = self.forest.node(at).site.clone();
        self.refusals.push(code, &site, message);
    }

    fn header(&mut self) -> Header {
        let mut header = Header {
            class: Class::Full,
            class_source: ClassSource::Default,
            class_site: None,
            purpose: Purpose::Check,
            wait_cap_ms: WAIT_CAP_DEFAULT_MS,
            run_timeout_ms: None,
            step_timeout_ms: None,
            reserve: None,
            serves: Vec::new(),
            has_base: false,
            base: None,
            guards: Guards::default(),
            har: false,
            allow_hosts: Vec::new(),
            capture_storage: crate::program::CaptureStorage::default(),
            forbid_eval: false,
            forbid_duration_waits: false,
            forbid_optional: false,
        };
        let Some(probe) = self.probe() else {
            return header;
        };
        let children = self.forest.node(probe).children.clone();
        for name in SINGLE_HEADERS {
            let written: Vec<usize> = children
                .iter()
                .copied()
                .filter(|child| self.forest.docs[0].nodes[*child].name == *name)
                .collect();
            for again in written.iter().skip(1) {
                self.refuse(
                    Code::HeaderRepeated,
                    At {
                        doc: 0,
                        node: *again,
                    },
                    format!("`{name}` is written more than once in the header"),
                );
            }
        }
        for child in children {
            let at = At {
                doc: 0,
                node: child,
            };
            match self.forest.node(at).item {
                Some(Item::ClassDecl(decl)) => {
                    header.class_source = ClassSource::Declared;
                    header.class_site = Some(self.forest.node(at).site.clone());
                    header.class = match decl.class {
                        webprobe_kdl::types::BrowserClass::Light => Class::Light,
                        _ => Class::Full,
                    };
                }
                Some(Item::Purpose(decl)) => {
                    header.purpose = Purpose::from(decl.purpose);
                    let reasoned = decl.reason.as_deref().is_some_and(|r| !r.trim().is_empty());
                    if header.purpose == Purpose::Extract && !reasoned {
                        self.refuse(
                            Code::ExtractWithoutReason,
                            at,
                            "`purpose extract` needs a `reason=\"…\"` saying why the document \
                             captures instead of checking"
                                .to_owned(),
                        );
                    }
                }
                Some(Item::CaptureStorage(decl)) => {
                    let min_bytes = decl
                        .min_bytes
                        .unwrap_or(crate::policy::CAPTURE_MIN_BYTES_DEFAULT);
                    if min_bytes > crate::policy::CAPTURE_MIN_BYTES_MAX {
                        self.refuse(
                            Code::CaptureStorageMinBytes,
                            at,
                            format!(
                                "`capture-storage min-bytes={min_bytes}` is outside 0..={}",
                                crate::policy::CAPTURE_MIN_BYTES_MAX
                            ),
                        );
                    } else {
                        header.capture_storage = crate::program::CaptureStorage {
                            artifacts: matches!(
                                decl.mode,
                                webprobe_kdl::types::CaptureStorageMode::Artifacts
                            ),
                            min_bytes,
                        };
                    }
                }
                Some(Item::WaitCap(cap)) => {
                    if cap.ms <= WAIT_CAP_DEFAULT_MS || cap.ms > WAIT_CAP_CEILING_MS {
                        self.refuse(
                            Code::WaitCapRange,
                            at,
                            format!(
                                "`wait-cap {}` is outside {}..={} ms: the cap is {WAIT_CAP_DEFAULT_MS} ms unless raised, to at most {WAIT_CAP_CEILING_MS} ms",
                                cap.ms,
                                WAIT_CAP_DEFAULT_MS + 1,
                                WAIT_CAP_CEILING_MS
                            ),
                        );
                    } else {
                        header.wait_cap_ms = cap.ms;
                    }
                }
                Some(Item::Timeouts(timeouts)) => {
                    header.run_timeout_ms = timeouts.run_ms;
                    header.step_timeout_ms = timeouts.step_ms;
                }
                Some(Item::Guard(guard)) => {
                    header.guards = Guards {
                        console: guard.console,
                        page_error: guard.page_error,
                        csp_violation: guard.csp_violation,
                        external: guard.external,
                    };
                }
                Some(Item::Serve(serve)) => {
                    header.serves.push(HeaderServe {
                        at,
                        dir: serve.dir.as_ref().map(|dir| dir.as_str().to_owned()),
                        command: serve
                            .command
                            .as_ref()
                            .map(|command| command.as_str().to_owned()),
                        health: serve
                            .health
                            .as_ref()
                            .map(|health| health.as_str().to_owned()),
                        name: serve.r#as.as_str().to_owned(),
                        csp: serve.csp.clone(),
                    });
                }
                Some(Item::Reserve(decl)) => {
                    if header.reserve.is_none() {
                        header.reserve = Some(ReserveDecl {
                            site: self.forest.node(at).site.clone(),
                            memory_mib: decl.memory_mib,
                            cores: decl.cores.clone().map(|cores| cores.as_str().to_owned()),
                        });
                    }
                }
                Some(Item::Base(base)) => {
                    header.has_base = true;
                    if header.base.is_none() {
                        header.base = Some(base.url.as_str().to_owned());
                    }
                }
                Some(Item::Har(har)) => {
                    header.har = har.enabled;
                }
                Some(Item::AllowHosts(allow)) => {
                    for host in &allow.hosts {
                        header.allow_hosts.push((at, host.as_str().to_owned()));
                    }
                }
                Some(Item::Forbid(forbid)) => {
                    use webprobe_kdl::types::Forbiddable;
                    for item in &forbid.items {
                        match item {
                            Forbiddable::Eval => header.forbid_eval = true,
                            Forbiddable::DurationWaits => header.forbid_duration_waits = true,
                            Forbiddable::Optional => header.forbid_optional = true,
                        }
                    }
                }
                _ => {}
            }
        }
        header
    }

    /// Document-shape rules: one probe, fragment-only imports, and the
    /// context and page lifecycle.
    fn structure(&mut self) {
        let entry = &self.forest.docs[0];
        let probes: Vec<usize> = entry
            .roots
            .iter()
            .copied()
            .filter(|at| entry.nodes[*at].name == "probe")
            .collect();
        for again in probes.iter().skip(1) {
            self.refuse(
                Code::ProbeRepeated,
                At {
                    doc: 0,
                    node: *again,
                },
                "a document holds at most one `probe`".to_owned(),
            );
        }
        for doc in 1..self.forest.docs.len() {
            let roots = self.forest.docs[doc].roots.clone();
            for root in roots {
                let at = At { doc, node: root };
                let name = self.forest.node(at).name.clone();
                if name != "fragment" {
                    self.refuse(
                        Code::ImportNotFragment,
                        at,
                        format!("an imported document holds only fragments, not `{name}`"),
                    );
                }
            }
        }
        if let Some(probe) = self.probe() {
            steps::lifecycle(self, probe);
        }
    }

    /// Every node a run of the probe can reach, with each `include`
    /// expanded at its site; for a document without a probe, every
    /// fragment of the entry document.
    fn expand(&mut self) -> Result<Vec<At>, LowerError> {
        let mut reached = Vec::new();
        let starts: Vec<At> = match self.probe() {
            Some(probe) => vec![probe],
            None => self.forest.docs[0]
                .roots
                .iter()
                .map(|node| At {
                    doc: 0,
                    node: *node,
                })
                .collect(),
        };
        for start in starts {
            let mut stack = Vec::new();
            if self.forest.node(start).name == "fragment" {
                stack.push(start);
            }
            self.reach(start, &mut stack, &mut reached)?;
        }
        Ok(reached)
    }

    fn reach(
        &mut self,
        at: At,
        stack: &mut Vec<At>,
        reached: &mut Vec<At>,
    ) -> Result<(), LowerError> {
        reached.push(at);
        if let Some(Item::Include(include)) = self.forest.node(at).item {
            let fragment = self.fragment_of(&include.fragment)?;
            if stack.contains(&fragment) {
                self.refuse(
                    Code::IncludeCycle,
                    at,
                    format!(
                        "`include {}` re-enters a fragment it is included from",
                        include.fragment.written()
                    ),
                );
            } else if stack.len() >= INCLUDE_MAX_DEPTH {
                self.refuse(
                    Code::IncludeDepth,
                    at,
                    format!("includes nest deeper than {INCLUDE_MAX_DEPTH}"),
                );
            } else {
                stack.push(fragment);
                let children = self.forest.node(fragment).children.clone();
                for child in children {
                    self.reach(
                        At {
                            doc: fragment.doc,
                            node: child,
                        },
                        stack,
                        reached,
                    )?;
                }
                stack.pop();
            }
        }
        let children = self.forest.node(at).children.clone();
        for child in children {
            self.reach(
                At {
                    doc: at.doc,
                    node: child,
                },
                stack,
                reached,
            )?;
        }
        Ok(())
    }

    /// The fragment declaration an include names, as the link stage
    /// resolved it.
    pub(crate) fn fragment_of(
        &self,
        reference: &webprobe_kdl::types::FragmentRef,
    ) -> Result<At, LowerError> {
        let link = self.reading.link_of(&reference.0).ok_or_else(|| {
            LowerError::Inconsistent(format!("`{}` was not linked", reference.written()))
        })?;
        let [target] = link.candidates.as_slice() else {
            return Err(LowerError::Inconsistent(format!(
                "`{}` did not resolve to one fragment",
                reference.written()
            )));
        };
        let doc = self.forest.doc_of(target.node.source.0).ok_or_else(|| {
            LowerError::Inconsistent(format!(
                "`{}` resolved into an unread document",
                reference.written()
            ))
        })?;
        let at = At {
            doc,
            node: target.node.index as usize,
        };
        if self.forest.docs[doc]
            .nodes
            .get(at.node)
            .map(|node| node.name.as_str())
            != Some("fragment")
        {
            return Err(LowerError::Inconsistent(format!(
                "`{}` resolved to a node that is not a fragment",
                reference.written()
            )));
        }
        Ok(at)
    }

    /// Every axis value must be known before the lease, where the cells
    /// are fanned out and counted: a literal, or, for `from=`, one
    /// reference to a host read vet performs (resolved and counted by
    /// vet's host reads, which know what the file holds). A `${…}` among
    /// the written values is no such value.
    fn axes(&mut self, expanded: &[At]) {
        for at in expanded {
            let node = self.forest.node(*at);
            if node.name != "axis" {
                continue;
            }
            let name = node
                .arg(0)
                .and_then(crate::tree::Scalar::text)
                .unwrap_or("")
                .to_owned();
            if let Some(from) = node.prop("from") {
                let written = from.text().unwrap_or("").to_owned();
                if node.args.len() > 1 {
                    self.refuse(
                        Code::AxisNotLiteral,
                        *at,
                        format!(
                            "`axis {name}` writes `from=` and literal values; an axis takes one or the other"
                        ),
                    );
                } else if !is_one_reference(&written) {
                    self.refuse(
                        Code::AxisNotLiteral,
                        *at,
                        format!(
                            "`axis {name} from={written:?}` is not one `${{name}}` or `${{name.path}}` reference \
                             to a host read"
                        ),
                    );
                }
                continue;
            }
            for value in node.args.iter().skip(1) {
                if value.text().is_some_and(|text| text.contains("${")) {
                    self.refuse(
                        Code::AxisNotLiteral,
                        *at,
                        format!(
                            "`axis {name}` writes a ${{…}} value, so the cell set is not known \
                             before the lease; take the values from a host read with \
                             `from=\"${{name.path}}\"`"
                        ),
                    );
                }
            }
        }
    }

    /// Under declared light, refuse every reached step that needs a
    /// capability the declaration lacks, or runs opaque script; without
    /// multi-page support a light context holds one page.
    fn classes(&mut self, header: &Header, expanded: &[At], light: &Declaration) {
        if header.class != Class::Light {
            return;
        }
        for at in expanded {
            let node = self.forest.node(*at);
            let name = node.name.clone();
            // `in-frame` refuses by name, not as one capability among
            // many: lightpanda exposes no contentDocument, so frame
            // scoping is full-only and no capability the light
            // declaration could carry would make it honest.
            if name == "in-frame" {
                self.refuse(
                    Code::InFrameUnsupportedUnderLight,
                    *at,
                    "`in-frame` under `class light`: the light engine exposes no contentDocument, \
                     so no frame-scoped locator can resolve; frame scoping is full-only and the \
                     document declares `class light`"
                        .to_owned(),
                );
                continue;
            }
            self.light_pass_through(*at, light);
            let node = self.forest.node(*at);
            let locators = steps::locator_needs(&name, node);
            let needs = match class::needs(&name, node.item) {
                Need::Opaque(_) => {
                    self.refuse(
                        Code::OpaqueUnderLight,
                        *at,
                        format!("`{name}` runs opaque script, which the declared light class does not admit"),
                    );
                    continue;
                }
                Need::Flags(needs) => needs.union(locators),
                Need::None | Need::Form => locators,
            };
            // In a session segment a named context persists beside the
            // default context that always stands, so it needs a second
            // live browser context; a document's contexts are
            // sequential blocks, and an unnamed one never is a second.
            let needs = if self.segment && name == "context" && node.arg(0).is_some() {
                needs.with(Capability::MultiBrowserContext)
            } else {
                needs
            };
            let (no, pending) = light.missing(needs);
            if !no.is_empty() {
                // Downloads refuse by name, not as one capability among
                // many: the guard stays armed for a light revision whose
                // declaration drops downloads again — the verified 1.0.7
                // declaration carries them, so no document reaches it.
                let (code, message) = if name == "download" {
                    (
                        Code::DownloadsUnsupportedUnderLight,
                        "`download` under `class light`: downloads are not declared for this \
                         light revision, and no file can be watched for; the document declares \
                         `class light`"
                            .to_owned(),
                    )
                } else if name == "identity" || name == "proxy" {
                    (
                        Code::EngineLacksCapability,
                        format!(
                            "`{name}` under `class light`: the light engine's declaration does not \
                             carry {}, and a capability is declared only from a recorded probe; the \
                             document declares `class light`",
                            spelled(no)
                        ),
                    )
                } else if name == "popup" {
                    (
                        Code::PopupsUnsupportedUnderLight,
                        "`popup` under `class light`: the light engine announces no target for a \
                         page its opener creates, so no popup can be bound; popups are full-only \
                         and the document declares `class light`"
                            .to_owned(),
                    )
                } else {
                    (
                        Code::FullOnlyUnderLight,
                        format!(
                            "`{name}` in this form needs {}, which the light class does not have; the document declares `class light`{}",
                            spelled(no),
                            if name == "context" && no.has(Capability::MultiBrowserContext) {
                                "; a light session has one context, whose pages need no `context` \
                                 around them"
                            } else {
                                ""
                            }
                        ),
                    )
                };
                self.refuse(code, *at, message);
            } else if !pending.is_empty() {
                self.refuse(
                    Code::CapabilityUnverifiedUnderLight,
                    *at,
                    format!(
                        "`{name}` needs {}, which is pending verification on the light class; the document declares `class light`",
                        spelled(pending)
                    ),
                );
            }
        }
        if light.support(Capability::MultiPageContext) != Support::Yes
            && let Some(probe) = self.probe()
        {
            steps::light_cardinality(self, probe);
        }
    }

    /// What the light engine cannot carry of a declared identity or
    /// proxy, refused before the lease (recorded probe, 2026-12-09,
    /// lightpanda 1.0.4 and 1.0.7): a user agent naming "Mozilla" is
    /// answered and silently ignored, an `https://` proxy has no recorded
    /// probe, and a bypass entry is honoured only in a form libcurl's
    /// NO_PROXY matches. A declaration without the capability is left to
    /// the capability refusal.
    fn light_pass_through(&mut self, at: At, light: &Declaration) {
        match self.forest.node(at).item {
            Some(Item::Identity(identity))
                if light.support(Capability::Identity) == Support::Yes =>
            {
                let agent = identity.user_agent.clone().unwrap_or_default();
                if agent.to_ascii_lowercase().contains("mozilla") {
                    self.refuse(
                        Code::IdentityImpersonationUnderLight,
                        at,
                        format!(
                            "the `identity` `user-agent=` {agent:?} names \"Mozilla\": the light \
                             engine forbids an agent that impersonates another browser and keeps \
                             its own in its place, so the identity would not be sent; the \
                             document declares `class light`"
                        ),
                    );
                }
            }
            Some(Item::Proxy(proxy)) if light.support(Capability::Proxy) == Support::Yes => {
                let url = proxy.url.clone();
                let bypass = proxy.bypass.clone();
                if url.starts_with("https://") {
                    self.refuse(
                        Code::ProxyInvalid,
                        at,
                        format!(
                            "the proxy {url:?} is an https proxy, which no recorded probe has the \
                             light engine reach (it takes an http proxy); the document \
                             declares `class light`"
                        ),
                    );
                }
                if let Some(Err(why)) = bypass
                    .as_deref()
                    .filter(|list| !list.is_empty())
                    .map(|list| crate::no_proxy::light_no_proxy(Some(list)))
                {
                    self.refuse(
                        Code::ProxyInvalid,
                        at,
                        format!("{why}; the document declares `class light`"),
                    );
                }
            }
            _ => {}
        }
    }

    /// The engine the command line selected beside the class. Engines
    /// are full-class renderers, so an engine under an effective light
    /// class is a refusal; under full, every reached step is judged
    /// against the engine's declaration.
    fn engines(&mut self, header: &Header, expanded: &[At], engine: Option<(&str, &Declaration)>) {
        let Some((name, declaration)) = engine else {
            return;
        };
        if header.class == Class::Light {
            let site = header
                .class_site
                .clone()
                .or_else(|| {
                    self.probe()
                        .map(|probe| self.forest.node(probe).site.clone())
                })
                .unwrap_or_else(|| {
                    let entry = &self.forest.docs[0];
                    entry.nodes.first().map_or_else(
                        || crate::refusal::Site::new(&entry.path, 1, 1),
                        |node| node.site.clone(),
                    )
                });
            self.refusals.push(
                Code::EngineUnderLight,
                &site,
                format!(
                    "`--engine {name}` names a full-class engine, but the document runs on class \
                     light; the light engine is lightpanda alone and has no engine axis"
                ),
            );
            return;
        }
        for at in expanded {
            let node = self.forest.node(*at);
            let step = node.name.clone();
            let locators = steps::locator_needs(&step, node);
            let needs = match class::needs(&step, node.item) {
                Need::Flags(needs) => needs.union(locators),
                Need::Opaque(needs) => needs.union(locators),
                Need::None | Need::Form => locators,
            };
            let (no, pending) = declaration.missing(needs);
            if no.is_empty() && pending.is_empty() {
                continue;
            }
            let missing = spelled(no.union(pending));
            self.refuse(
                Code::EngineLacksCapability,
                *at,
                format!(
                    "`{step}` in this form needs {missing}, which the {name} engine's declaration \
                     does not carry; an engine capability is declared only from recorded driver \
                     facts, so the step runs on the default chromium engine or not at all"
                ),
            );
        }
    }

    /// The `allow-hosts` entries: at most [`crate::hosts::MAX_HOSTS`],
    /// and each one written without a reference a host pattern or an
    /// origin ([`crate::hosts::HostPattern::parse`]); one that
    /// interpolates is judged once rendered, before the first page.
    fn allow_hosts(&mut self, header: &Header) {
        if let Some((at, _)) = header.allow_hosts.get(crate::hosts::MAX_HOSTS) {
            self.refuse(
                Code::AllowHostsPattern,
                *at,
                format!(
                    "`allow-hosts` names more than {} hosts",
                    crate::hosts::MAX_HOSTS
                ),
            );
        }
        for (at, text) in &header.allow_hosts {
            if text.contains("${") {
                continue;
            }
            if let Err(why) = crate::hosts::HostPattern::parse(text) {
                self.refuse(
                    Code::AllowHostsPattern,
                    *at,
                    format!("`allow-hosts {text:?}` is no host pattern or origin: {why}"),
                );
            }
        }
    }

    fn forbidden(&mut self, header: &Header, expanded: &[At]) {
        for at in expanded {
            let node = self.forest.node(*at);
            let name = node.name.clone();
            if header.forbid_eval && (name == "eval" || name == "init-script") {
                self.refuse(
                    Code::Forbidden,
                    *at,
                    format!("`{name}` is excluded by `forbid eval`"),
                );
            }
            if header.forbid_duration_waits && name == "wait-at-least" {
                self.refuse(
                    Code::Forbidden,
                    *at,
                    "`wait-at-least` is excluded by `forbid duration-waits`".to_owned(),
                );
            }
            let optional = matches!(node.prop("optional"), Some(crate::tree::Scalar::Bool(true)));
            if header.forbid_optional && optional {
                self.refuse(
                    Code::Forbidden,
                    *at,
                    format!("`optional=#true` on `{name}` is excluded by `forbid optional`"),
                );
            }
        }
    }

    /// Every typed item of the reading with its node.
    pub(crate) fn items(&self) -> Vec<(At, &'r Item)> {
        let mut found = Vec::new();
        for item in self.reading.items() {
            let node = match item {
                TypedItem::Record { node, .. } | TypedItem::Declaration { node, .. } => node,
                _ => continue,
            };
            let Some(doc) = self.forest.doc_of(node.source.0) else {
                continue;
            };
            let at = At {
                doc,
                node: node.index as usize,
            };
            if let Some(item) = self.forest.node(at).item {
                found.push((at, item));
            }
        }
        found
    }
}

/// Capability spellings, quoted and comma-separated.
fn spelled(set: Capabilities) -> String {
    set.iter()
        .map(|capability| format!("`{}`", capability.spelling()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A reporting assertion's site, `expect-no-request` among them; a
/// loop's `until` judges too, since a held one records a check and an
/// exhausted one errors. `retry-until` always holds its `until`.
fn is_check_site(forest: &Forest<'_>, at: At) -> bool {
    let node = forest.node(at);
    match node.name.as_str() {
        "expect" | "expect-all-matches" | "expect-fields" | "expect-focused" | "expect-ordered"
        | "expect-same-set" | "expect-no-request" | "retry-until" => true,
        "repeat" => node
            .children
            .iter()
            .any(|child| forest.docs[at.doc].nodes[*child].name == "until"),
        _ => false,
    }
}

/// A required capture site: a content read with `as=` (see
/// `program::CAPTURE_READS`), a `list` with `append-to=`, a `download`, a `screenshot as=`, an
/// `http save-body=#true` or a `fetch`. An `optional=#true`
/// step never counts, since its absence is absorbed and a run that
/// captured nothing would still pass.
fn is_capture_site(forest: &Forest<'_>, at: At) -> bool {
    let node = forest.node(at);
    if matches!(node.prop("optional"), Some(Scalar::Bool(true))) {
        return false;
    }
    let named = |key: &str| node.prop(key).is_some();
    match node.name.as_str() {
        "download" => true,
        "screenshot" => named("as"),
        "http" => matches!(node.prop("save-body"), Some(Scalar::Bool(true))),
        // A `fetch` is a file or a failed step; it always captures.
        "fetch" => true,
        // A `list … append-to=` accumulates a capture the loop binds.
        "list" if named("append-to") => true,
        name => named("as") && crate::program::CAPTURE_READS.contains(&name),
    }
}

/// Whether `text` is exactly one `${name}` or `${name.path}` reference,
/// unfiltered and with nothing around it.
fn is_one_reference(text: &str) -> bool {
    crate::template::next_interpolation(text, 0).is_some_and(|reference| {
        reference.open == 0 && reference.close == text.len() && reference.filter.is_none()
    })
}
