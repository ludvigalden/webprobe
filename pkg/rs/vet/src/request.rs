//! One vet: the request a host makes, the hooks it answers, and the
//! report it gets back. The binary and an embedding host make the same
//! request; only the hooks differ.

use std::path::Path;

use webprobe_kdl::{Item, Reading};
use webprobe_plan::{
    Class, ClassSource, Code, Declaration, Deny, HostFs, LowerError, Plan, Purpose, ReserveDecl,
    Site,
};
use webprobe_report::Refusal;

use crate::host::{self, HostNeed, HostReads};

/// Where the vetted text sits in the file a reader of the report knows:
/// the label sites name instead of the reading's own path, and the line
/// and column the text starts at. A whole file starts at 1:1; a subtree
/// embedded in a larger document starts where it is written, and every
/// site inside it is reported relative to that file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteOrigin {
    label: String,
    /// The 1-based line of the file the text's first line is.
    line: u32,
    /// The 1-based column of the file the text's first column is, on
    /// that first line; later lines keep their own columns.
    column: u32,
}

impl SiteOrigin {
    /// A whole file, shown as `label`.
    pub fn file(label: impl Into<String>) -> Self {
        Self::embedded(label, 1, 1)
    }

    /// A subtree of the file `label`, starting at `line`:`column`, each
    /// 1-based; 0 is taken as 1.
    pub fn embedded(label: impl Into<String>, line: u32, column: u32) -> Self {
        Self {
            label: label.into(),
            line: line.max(1),
            column: column.max(1),
        }
    }

    /// The label sites name instead of the reading's entry path.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The 1-based line of the file the text starts at.
    pub fn line(&self) -> u32 {
        self.line
    }

    /// The 1-based column of the file the text starts at, on its first
    /// line.
    pub fn column(&self) -> u32 {
        self.column
    }

    /// A position of the text as a position of the file. Line 0 is no
    /// position and stays 0.
    fn place(&self, line: u32, column: u32) -> (u32, u32) {
        if line == 0 {
            return (0, column);
        }
        let column = if line == 1 && column > 0 {
            column.saturating_add(self.column.saturating_sub(1))
        } else {
            column
        };
        (line.saturating_add(self.line.saturating_sub(1)), column)
    }
}

/// The engine `class full` runs beside the class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Engine {
    #[default]
    Chromium,
    Firefox,
    Webkit,
}

impl Engine {
    pub fn spelling(self) -> &'static str {
        match self {
            Engine::Chromium => "chromium",
            Engine::Firefox => "firefox",
            Engine::Webkit => "webkit",
        }
    }

    /// The declaration lowering consults beside the class, `None` for
    /// the default engine, whose classes carry their own.
    pub fn declaration(self) -> Option<(&'static str, &'static Declaration)> {
        match self {
            Engine::Chromium => None,
            Engine::Firefox => Some(("firefox", &webprobe_plan::FIREFOX)),
            Engine::Webkit => Some(("webkit", &webprobe_plan::WEBKIT)),
        }
    }
}

/// What the host can grant one run at most: a `reserve` above it is
/// refused as `reserve-exceeds-budget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub memory_bytes: u64,
    pub millicores: u64,
}

/// Where the budget comes from, asked only when the document declares a
/// `reserve`. `None` is a failure the host keeps its own account of.
pub trait BudgetSource {
    fn budget(&self) -> Option<Budget>;
}

impl BudgetSource for Budget {
    fn budget(&self) -> Option<Budget> {
        Some(*self)
    }
}

/// A document read under the built-in schema, and the path its entry
/// document carries in the reading's sites.
pub struct Read {
    pub reading: Reading<Item>,
    pub entry: String,
}

/// How the request's text becomes a reading. `None` is a failure the
/// host keeps its own account of.
///
/// A reader must read the documents the text imports through the same
/// [`HostFs`] the request names, so that what vet judges about a path
/// is what was read from it. When that filesystem does not resolve
/// links ([`HostFs::resolves_links`]), vet cannot tell where a path
/// really leads and refuses every `import`, `serve` and host path as
/// `policy-denied`.
pub trait Reader {
    fn read(&self, source: &str) -> Option<Read>;
}

/// The host's judgement of the document's `provider` steps: each call's
/// provider name and site, already placed in the file. Its refusals are
/// reported as given; `None` is a failure the host keeps its own account
/// of.
pub trait ProviderCheck {
    fn check(&self, calls: &[(String, Site)]) -> Option<Vec<Refusal>>;

    /// The host's judgement of the `secret` steps that name a command
    /// source: each source's name, the reference that spelled it and
    /// its site. It runs after [`Self::check`], whose manifest it may
    /// reuse. The default refuses every source as undeclared: a host
    /// that judges no manifest declares none.
    fn sources(&self, sources: &[(String, String, Site)]) -> Option<Vec<Refusal>> {
        Some(
            sources
                .iter()
                .map(|(name, reference, site)| {
                    Refusal::new(
                        site.path.clone(),
                        site.line,
                        site.column,
                        Code::SecretSourceUndeclared.spelling(),
                        format!(
                            "`secret {reference:?}` names the command source `{name}`, which the \
                             vetting host declares no manifest for"
                        ),
                    )
                })
                .collect(),
        )
    }
}

/// What a vetting host lets an embedded document do. Each item the
/// policy does not allow is refused as `policy-denied`, naming it. A
/// denied document is refused before it is lowered: vet probes no path
/// it names and reads no host file through the request's [`HostFs`].
/// The [`Reader`] runs first, so the documents an `import` names may
/// already have been read when that import is denied.
///
/// A host starts from [`VetPolicy::ALLOW_ALL`], as the `webprobe` binary
/// does, or from [`VetPolicy::deny_all`], which [`VetRequest::new`]
/// takes, and sets the fields it means to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VetPolicy {
    /// Items that name a host path: `const-from`, `read-file`, `glob`,
    /// `upload`, `body-file`, `init-script file=`, `load-cookies`,
    /// `cookies save=`, client certificates, extensions, profiles.
    pub allow_host_reads: bool,
    pub allow_serve: bool,
    pub allow_import: bool,
    /// `eval` and `init-script`.
    pub allow_eval: bool,
    /// `har #true`.
    pub allow_har: bool,
    /// The most the run may reserve. When set, a document must declare
    /// both `reserve` fields within it, since the lease takes declared
    /// fields as written and may raise undeclared ones to the budget.
    pub max_reserve: Option<ReserveCap>,
}

impl VetPolicy {
    /// Everything allowed, no cap.
    pub const ALLOW_ALL: VetPolicy = VetPolicy {
        allow_host_reads: true,
        allow_serve: true,
        allow_import: true,
        allow_eval: true,
        allow_har: true,
        max_reserve: None,
    };

    /// Every item denied, no reserve cap: a document that names no host
    /// path and serves, imports, evaluates and records nothing.
    pub const fn deny_all() -> Self {
        VetPolicy {
            allow_host_reads: false,
            allow_serve: false,
            allow_import: false,
            allow_eval: false,
            allow_har: false,
            max_reserve: None,
        }
    }

    /// This policy with `cap` as the most the run may reserve.
    pub const fn with_max_reserve(mut self, cap: ReserveCap) -> Self {
        self.max_reserve = Some(cap);
        self
    }

    fn deny(&self, fs: &dyn HostFs) -> Deny {
        Deny {
            unlinked: !fs.resolves_links(),
            host_paths: !self.allow_host_reads,
            serve: !self.allow_serve,
            import: !self.allow_import,
            eval: !self.allow_eval,
            har: !self.allow_har,
        }
    }
}

/// The most a `reserve` header may declare under a host's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReserveCap {
    pub memory_mib: u64,
    pub millicores: u64,
}

impl ReserveCap {
    pub const fn new(memory_mib: u64, millicores: u64) -> Self {
        ReserveCap {
            memory_mib,
            millicores,
        }
    }
}

/// One vet. Made with [`VetRequest::new`] and the `with_` setters.
#[non_exhaustive]
pub struct VetRequest<'a> {
    /// The probe document, verbatim.
    pub source: &'a str,
    pub origin: SiteOrigin,
    pub reader: &'a dyn Reader,
    /// The document root imports and host paths resolve under.
    pub root: &'a Path,
    /// Values for the document's params, like `--set`, for host paths.
    pub params: &'a [(String, String)],
    /// The class the command line declares: it raises a light document
    /// to full and may never lower a declared one.
    pub class: Option<Class>,
    pub engine: Engine,
    pub policy: VetPolicy,
    pub fs: &'a dyn HostFs,
    /// The host's budget for `reserve`; `None` judges no budget.
    pub budget: Option<&'a dyn BudgetSource>,
    /// The host's provider judgement. `None` declares no provider: every
    /// `provider` step is refused as `provider-undeclared`.
    pub providers: Option<&'a dyn ProviderCheck>,
}

impl<'a> VetRequest<'a> {
    /// A request for `source`, read by `reader` under `root` through
    /// `fs`. It starts fail-closed: the whole file shown as `<input>`,
    /// no params, no command-line class, the default engine,
    /// [`VetPolicy::deny_all`] and no provider check (so every
    /// `provider` step is undeclared). The one unbounded default is the
    /// reservation: `deny_all` sets no `max_reserve`, and no budget is
    /// probed unless [`VetRequest::with_budget`] gives one, so a
    /// `reserve` is judged only against its class defaults.
    pub fn new(
        source: &'a str,
        reader: &'a dyn Reader,
        root: &'a Path,
        fs: &'a dyn HostFs,
    ) -> Self {
        VetRequest {
            source,
            origin: SiteOrigin::file("<input>"),
            reader,
            root,
            params: &[],
            class: None,
            engine: Engine::default(),
            policy: VetPolicy::deny_all(),
            fs,
            budget: None,
            providers: None,
        }
    }

    pub fn with_origin(mut self, origin: SiteOrigin) -> Self {
        self.origin = origin;
        self
    }

    pub fn with_params(mut self, params: &'a [(String, String)]) -> Self {
        self.params = params;
        self
    }

    pub fn with_class(mut self, class: Option<Class>) -> Self {
        self.class = class;
        self
    }

    pub fn with_engine(mut self, engine: Engine) -> Self {
        self.engine = engine;
        self
    }

    pub fn with_policy(mut self, policy: VetPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_budget(mut self, budget: &'a dyn BudgetSource) -> Self {
        self.budget = Some(budget);
        self
    }

    pub fn with_providers(mut self, providers: &'a dyn ProviderCheck) -> Self {
        self.providers = Some(providers);
        self
    }
}

/// Why a vet produced no report: a hook failed, or the layers under the
/// document disagree. Neither is a verdict about the document.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// A hook returned `None`; the host holds the account.
    Host,
    /// An infrastructure failure, in one line.
    Infra(String),
}

/// What vet found: the refusals, or an accepted plan with the facts the
/// verdict reports.
///
/// `accepted.is_some()` is the only signal that the document is
/// accepted. An empty `refusals` alone is not one, and `facts` is
/// present for some refused documents too.
#[derive(Debug)]
#[non_exhaustive]
pub struct VetReport {
    /// Every refusal, placed in the file; empty when the document is
    /// accepted.
    pub refusals: Vec<Refusal>,
    /// The facts of a lowered document, refused for other reasons or
    /// not.
    pub facts: Option<Facts>,
    /// The host reads the document makes, each with its verb, placed
    /// site and rendered path, read or not, so a host can stage them.
    /// Their sites are placed in the file the origin names, unlike the
    /// keys of [`Accepted::hosts`].
    pub host_reads: Vec<HostNeed>,
    /// The plan and the host reads it runs on, when nothing refused.
    pub accepted: Option<Accepted>,
    /// The digest of the built-in schema ([`crate::schema::digest`]),
    /// kdlith's canonical tree digest of the documents. The library
    /// compiles the schema itself from that embedded tree
    /// ([`crate::schema::Schema::builtin`]), and the readers the
    /// library and the `webprobe` binary supply read under exactly it,
    /// so it is the digest of the schema the document was read under.
    /// A [`Reader`] a host writes over another schema states its own
    /// digest; this one says only which schema this library carries.
    pub builtin_schema: String,
}

/// An accepted document: its plan and what vet read for it.
///
/// Its `Debug` shows the plan's facts and the host reads' sites, verbs
/// and sizes, never a value the document holds or a host file gave.
#[non_exhaustive]
pub struct Accepted {
    pub plan: Plan,
    /// What vet read, keyed by the reading's own sites (the entry's path
    /// and positions as read, not placed): the sites the plan's steps
    /// carry, so the interpreter finds each step's read by its site.
    pub hosts: HostReads,
    /// The worst-case iteration count of the document's nested loops:
    /// the plan's, raised by the cells of a matrix whose axes took their
    /// values from a host read, which only the host reads could count.
    pub loop_iterations: u64,
}

impl std::fmt::Debug for Accepted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accepted")
            .field("class", &self.plan.class())
            .field("purpose", &self.plan.purpose())
            .field("check_sites", &self.plan.check_sites())
            .field("capture_sites", &self.plan.capture_sites())
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

/// The facts of a lowered document the verdict reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub class: Class,
    pub class_source: ClassSource,
    pub purpose: Purpose,
    pub check_sites: usize,
    /// Required capture sites.
    pub capture_sites: usize,
    pub imports: usize,
    pub wait_cap_ms: u64,
    pub loop_iterations: u64,
    /// The declared `reserve`, its site placed in the file.
    pub reservation: Option<ReserveDecl>,
    pub run_timeout_ms: Option<u64>,
}

/// How a class became the run's, as the verdict spells it.
pub fn class_source_spelling(source: ClassSource) -> &'static str {
    match source {
        ClassSource::Declared => "declared",
        ClassSource::CommandLine => "command line",
        _ => "default",
    }
}

/// How a value of the type a reading missed is written, where the type's
/// name does not say it.
fn shape(message: &str) -> Option<&'static str> {
    if message.contains("expects Locator, found string") {
        Some(
            "a locator starts with its kind: \"css=#save\", \"role=button[name=Save]\", \
             \"label=Email\", \"text=Save\" or \"testid=save\"",
        )
    } else if message.contains("expects VarName, found string") {
        Some("a name is written in small letters, digits and hyphens: `page-title`")
    } else {
        None
    }
}

/// Vet one document.
pub fn vet(request: &VetRequest<'_>) -> Result<VetReport, Fault> {
    let Read { reading, entry } = request.reader.read(request.source).ok_or(Fault::Host)?;
    let place = Placer {
        origin: &request.origin,
        entry: &entry,
    };
    let mut report = VetReport {
        refusals: Vec::new(),
        facts: None,
        host_reads: Vec::new(),
        accepted: None,
        builtin_schema: crate::schema::digest(),
    };
    if reading.failed() {
        // A failed reading that says nothing is the reader's fault, not
        // a verdict: an empty refusal list must never pass for one.
        if reading.diagnostics().is_empty() {
            return Err(Fault::Infra(
                "vet: the reading failed and reported no diagnostic".to_owned(),
            ));
        }
        for diagnostic in reading.diagnostics() {
            let (line, column) = place.at(
                diagnostic.source_path.as_deref(),
                diagnostic.line.unwrap_or(0),
                diagnostic.col.unwrap_or(0),
            );
            report.refusals.push(
                Refusal::new(
                    place.path(diagnostic.source_path.as_deref()),
                    line,
                    column,
                    diagnostic.code.as_str(),
                    place.say(diagnostic.message.as_deref().unwrap_or("")),
                )
                .with_notes(
                    diagnostic
                        .labels
                        .iter()
                        .map(|label| {
                            let note = place.say(&label.message);
                            // A note about another place says which, as
                            // the `{` of a block no `}` closes.
                            let elsewhere = label.source_path != diagnostic.source_path
                                || (label.line, label.col) != (diagnostic.line, diagnostic.col);
                            match (label.line, label.col) {
                                (Some(line), Some(column)) if elsewhere => {
                                    let path = label.source_path.as_deref();
                                    let (line, column) = place.at(path, line, column);
                                    let file = if label.source_path == diagnostic.source_path {
                                        String::new()
                                    } else {
                                        format!("{}:", place.path(path))
                                    };
                                    format!("{note} (at {file}{line}:{column})")
                                }
                                _ => note,
                            }
                        })
                        .chain(
                            shape(diagnostic.message.as_deref().unwrap_or("")).map(str::to_owned),
                        ),
                ),
            );
        }
        return Ok(report);
    }
    let infra = |error: LowerError| match error {
        LowerError::Inconsistent(why) => Fault::Infra(format!("vet: {why}")),
        _ => Fault::Infra("vet: lowering failed".to_owned()),
    };
    // A document the policy denies is refused for that alone, before
    // lowering: no path it names is probed, no host file read and the
    // host asked for nothing more.
    let denied = webprobe_plan::denied(&reading, request.policy.deny(request.fs)).map_err(infra)?;
    if !denied.is_empty() {
        report.refusals = denied
            .iter()
            .map(|refusal| place.refusal(&refusal.site, refusal.code, &refusal.message))
            .collect();
        return Ok(report);
    }
    let plan = match webprobe_plan::lower(
        &reading,
        request.root,
        request.fs,
        &webprobe_plan::LIGHT,
        request.class,
        request.engine.declaration(),
    ) {
        Ok(plan) => plan,
        Err(LowerError::Refused(refusals)) => {
            for refusal in &refusals {
                report
                    .refusals
                    .push(place.refusal(&refusal.site, refusal.code, &refusal.message));
            }
            return Ok(report);
        }
        Err(error) => return Err(infra(error)),
    };
    report.facts = Some(facts(&plan, &place));
    // A reservation above the policy's cap asks the host for nothing
    // more either.
    if let Some(refusal) = capped(&plan, request.policy.max_reserve, &place)? {
        report.refusals = vec![refusal];
        return Ok(report);
    }
    let mut refusals = reservation(&plan, request.budget, &place)?;
    let calls: Vec<(String, Site)> = crate::provider_calls(&plan.program().body)
        .into_iter()
        .map(|(name, site)| (name, place.site(&site)))
        .collect();
    match request.providers {
        Some(check) => refusals.extend(check.check(&calls).ok_or(Fault::Host)?),
        // No check declares no provider: every call is undeclared, as
        // the binary refuses it when no manifest is found.
        None => refusals.extend(calls.iter().map(|(name, site)| {
            Refusal::new(
                site.path.clone(),
                site.line,
                site.column,
                Code::ProviderUndeclared.spelling(),
                format!(
                    "`provider {name}` names a provider the vetting host declares none of: it \
                     checks no provider"
                ),
            )
        })),
    }
    // A command source of secrets is declared the same way a provider
    // is, in the same manifest, so the same host judges it.
    let sources: Vec<(String, String, Site)> = crate::secret_sources(&plan.program().body)
        .into_iter()
        .map(|(name, reference, site)| (name, reference, place.site(&site)))
        .collect();
    match request.providers {
        Some(check) => refusals.extend(check.sources(&sources).ok_or(Fault::Host)?),
        None => refusals.extend(sources.iter().map(|(name, reference, site)| {
            Refusal::new(
                site.path.clone(),
                site.line,
                site.column,
                Code::SecretSourceUndeclared.spelling(),
                format!(
                    "`secret {reference:?}` names the command source `{name}`, which the vetting \
                     host declares none of: it checks no manifest"
                ),
            )
        })),
    }
    // Every host read is resolved and read here, before the lease: what
    // it cannot read refuses the document.
    let pass = host::pass(plan.program(), request.root, request.params, request.fs);
    report.host_reads = pass
        .needs
        .iter()
        .map(|need| HostNeed {
            site: place.site(&need.site),
            ..need.clone()
        })
        .collect();
    for refusal in &pass.refusals {
        refusals.push(place.refusal(&refusal.site, refusal.code, &refusal.message));
    }
    if refusals.is_empty() {
        let loop_iterations = plan.loop_iterations().max(pass.loop_iterations);
        if let Some(facts) = report.facts.as_mut() {
            facts.loop_iterations = loop_iterations;
        }
        report.accepted = Some(Accepted {
            plan,
            hosts: pass.reads,
            loop_iterations,
        });
    } else {
        report.refusals = refusals;
    }
    Ok(report)
}

/// The facts of a lowered plan, sites placed.
fn facts(plan: &Plan, place: &Placer<'_>) -> Facts {
    Facts {
        class: plan.class(),
        class_source: plan.class_source(),
        purpose: plan.purpose(),
        check_sites: plan.check_sites(),
        capture_sites: plan.capture_sites(),
        imports: plan.imports(),
        wait_cap_ms: plan.wait_cap_ms(),
        loop_iterations: plan.loop_iterations(),
        reservation: plan.reservation().map(|reserve| ReserveDecl {
            site: place.site(&reserve.site),
            ..reserve.clone()
        }),
        run_timeout_ms: plan.run_timeout_ms(),
    }
}

/// The policy's reserve cap, refused once as `policy-denied` naming
/// `reserve`. The lease takes a declared field exactly and replaces an
/// undeclared one with the class default, or after enough runs with a
/// learned estimate bounded only by the host's budget. So under a cap a
/// document must declare both `memory-mib` and `cores`, each within the
/// cap: then what vet judges is what the lease takes. A field below its
/// class default is `under-reserve`, judged later.
fn capped(
    plan: &Plan,
    cap: Option<ReserveCap>,
    place: &Placer<'_>,
) -> Result<Option<Refusal>, Fault> {
    let Some(cap) = cap else {
        return Ok(None);
    };
    let limits = format!(
        "it allows at most {} MiB and {} millicores",
        cap.memory_mib, cap.millicores
    );
    let declared = plan
        .reservation()
        .and_then(|reserve| Some((reserve, reserve.memory_mib?, reserve.cores.as_deref()?)));
    let Some((reserve, memory_mib, cores)) = declared else {
        let site = match plan.reservation() {
            Some(reserve) => reserve.site.clone(),
            None => plan
                .class_site()
                .cloned()
                .unwrap_or_else(|| Site::new(place.entry, 0, 0)),
        };
        return Ok(Some(place.refusal(
            &site,
            Code::PolicyDenied,
            &format!(
                "`reserve` is denied by the vetting host's policy: the vetting host caps the \
                 reservation; declare reserve memory-mib and cores within it ({limits})"
            ),
        )));
    };
    let millicores = crate::cores::millicores(cores)
        .ok_or_else(|| Fault::Infra(format!("vet: `cores {cores}` does not parse as a decimal")))?;
    if memory_mib <= cap.memory_mib && millicores <= i128::from(cap.millicores) {
        return Ok(None);
    }
    Ok(Some(place.refusal(
        &reserve.site,
        Code::PolicyDenied,
        &format!(
            "`reserve` is denied by the vetting host's policy: it declares {memory_mib} MiB and \
             {millicores} millicores, and {limits}"
        ),
    )))
}

/// A `reserve` header's violations, one refusal per field below its
/// class default or above the host's budget. The budget is asked for
/// only when the document reserves something.
fn reservation(
    plan: &Plan,
    budget: Option<&dyn BudgetSource>,
    place: &Placer<'_>,
) -> Result<Vec<Refusal>, Fault> {
    let Some(reserve) = plan.reservation() else {
        return Ok(Vec::new());
    };
    let class = plan.class();
    let name = class.name();
    let cores = match reserve.cores.as_deref() {
        Some(spelling) => Some(crate::cores::millicores(spelling).ok_or_else(|| {
            Fault::Infra(format!(
                "vet: `cores {spelling}` does not parse as a decimal"
            ))
        })?),
        None => None,
    };
    let budget = match budget {
        Some(source) => Some(source.budget().ok_or(Fault::Host)?),
        None => None,
    };
    let mut refusals = Vec::new();
    let mut push =
        |code: Code, message: String| refusals.push(place.refusal(&reserve.site, code, &message));
    if let Some(v) = reserve.memory_mib.filter(|v| *v < class.default_mem_mib()) {
        push(
            Code::UnderReserve,
            format!(
                "`reserve memory-mib={v}` is below the {name} class default of {} MiB",
                class.default_mem_mib()
            ),
        );
    }
    if let (Some(v), Some(budget)) = (reserve.memory_mib, budget)
        && u128::from(v) << 20 > u128::from(budget.memory_bytes)
    {
        push(
            Code::ReserveExceedsBudget,
            format!(
                "`reserve memory-mib={v}` is above the effective budget of {} bytes",
                budget.memory_bytes
            ),
        );
    }
    if let Some(cores) = cores {
        if cores < i128::from(class.default_millicores()) {
            push(
                Code::UnderReserve,
                format!(
                    "`reserve cores={}` is below the {name} class default of {} millicores",
                    reserve.cores.as_deref().unwrap_or(""),
                    class.default_millicores()
                ),
            );
        }
        if let Some(budget) = budget
            && cores > i128::from(budget.millicores)
        {
            push(
                Code::ReserveExceedsBudget,
                format!(
                    "`reserve cores={}` is above the effective budget of {} millicores",
                    reserve.cores.as_deref().unwrap_or(""),
                    budget.millicores
                ),
            );
        }
    }
    Ok(refusals)
}

/// Places the reading's sites in the file the origin names.
struct Placer<'a> {
    origin: &'a SiteOrigin,
    /// The path the entry document carries in the reading.
    entry: &'a str,
}

impl Placer<'_> {
    fn is_entry(&self, path: Option<&str>) -> bool {
        path.is_none_or(|path| path == self.entry)
    }

    /// The path a site shows: the origin's label for the entry document
    /// (and for a diagnostic that names none), any other as read.
    fn path(&self, path: Option<&str>) -> String {
        match path {
            Some(path) if !self.is_entry(Some(path)) => path.to_owned(),
            _ => self.origin.label.clone(),
        }
    }

    fn at(&self, path: Option<&str>, line: u32, column: u32) -> (u32, u32) {
        if self.is_entry(path) {
            self.origin.place(line, column)
        } else {
            (line, column)
        }
    }

    fn site(&self, site: &Site) -> Site {
        let (line, column) = self.at(Some(&site.path), site.line, site.column);
        Site::new(&self.path(Some(&site.path)), line, column)
    }

    /// A message with the reading's entry path shown as the label.
    fn say(&self, message: &str) -> String {
        if self.entry.is_empty() {
            message.to_owned()
        } else {
            message.replace(self.entry, &self.origin.label)
        }
    }

    fn refusal(&self, site: &Site, code: Code, message: &str) -> Refusal {
        let site = self.site(site);
        Refusal::new(
            site.path,
            site.line,
            site.column,
            code.spelling(),
            self.say(message),
        )
    }
}
