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
/// links ([`HostFs::resolves_links`]), vet cannot tell where an import
/// really is and refuses every `import` as `policy-denied`.
pub trait Reader {
    fn read(&self, source: &str) -> Option<Read>;
}

/// The host's judgement of the document's `provider` steps: each call's
/// provider name and site, already placed in the file. Its refusals are
/// reported as given; `None` is a failure the host keeps its own account
/// of.
pub trait ProviderCheck {
    fn check(&self, calls: &[(String, Site)]) -> Option<Vec<Refusal>>;
}

/// What a vetting host lets an embedded document do. Each item the
/// policy does not allow is refused as `policy-denied`, naming it. A
/// denied document is refused before it is lowered: vet probes no path
/// it names and reads no host file. The default allows everything,
/// as the `webprobe` binary does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// The most a `reserve` may declare.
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

    fn deny(&self, fs: &dyn HostFs) -> Deny {
        Deny {
            unlinked_imports: !fs.resolves_links(),
            host_paths: !self.allow_host_reads,
            serve: !self.allow_serve,
            import: !self.allow_import,
            eval: !self.allow_eval,
            har: !self.allow_har,
        }
    }
}

impl Default for VetPolicy {
    fn default() -> Self {
        Self::ALLOW_ALL
    }
}

/// The most a `reserve` header may declare under a host's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveCap {
    pub memory_mib: u64,
    pub millicores: u64,
}

/// One vet.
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

/// Why a vet produced no report: a hook failed, or the layers under the
/// document disagree. Neither is a verdict about the document.
#[derive(Clone, Debug, PartialEq, Eq)]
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
pub struct VetReport {
    /// Every refusal, placed in the file; empty when the document is
    /// accepted.
    pub refusals: Vec<Refusal>,
    /// The facts of a lowered document, refused for other reasons or
    /// not.
    pub facts: Option<Facts>,
    /// The host reads the document makes, each with its verb, placed
    /// site and rendered path, read or not, so a host can stage them.
    pub host_reads: Vec<HostNeed>,
    /// The plan and the host reads it runs on, when nothing refused.
    pub accepted: Option<Accepted>,
    /// The digest of the schema the document was vetted under.
    pub schema: String,
}

/// An accepted document: its plan and what vet read for it.
///
/// Its `Debug` shows the plan's facts and the host reads' sites, verbs
/// and sizes, never a value the document holds or a host file gave.
pub struct Accepted {
    pub plan: Plan,
    pub hosts: HostReads,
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
        schema: crate::schema::digest(),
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
            report.refusals.push(Refusal::new(
                place.path(diagnostic.source_path.as_deref()),
                line,
                column,
                diagnostic.code.as_str(),
                place.say(diagnostic.message.as_deref().unwrap_or("")),
            ));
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
        report.accepted = Some(Accepted {
            plan,
            hosts: pass.reads,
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

/// A run whose reservation is above the policy's cap, refused once as
/// `policy-denied`. The reservation judged is the one the lease would
/// take: per field the larger of what `reserve` declares and the run's
/// class default, so a class whose default alone exceeds the cap is
/// refused without any `reserve`. The refusal names `reserve` when the
/// document declares one, else `class`.
fn capped(
    plan: &Plan,
    cap: Option<ReserveCap>,
    place: &Placer<'_>,
) -> Result<Option<Refusal>, Fault> {
    let Some(cap) = cap else {
        return Ok(None);
    };
    let class = plan.class();
    let reserve = plan.reservation();
    let declared_cores = match reserve.and_then(|reserve| reserve.cores.as_deref()) {
        Some(spelling) => crate::cores::millicores(spelling).ok_or_else(|| {
            Fault::Infra(format!(
                "vet: `cores {spelling}` does not parse as a decimal"
            ))
        })?,
        None => 0,
    };
    let memory_mib = reserve
        .and_then(|reserve| reserve.memory_mib)
        .unwrap_or(0)
        .max(class.default_mem_mib());
    let millicores = declared_cores.max(i128::from(class.default_millicores()));
    if memory_mib <= cap.memory_mib && millicores <= i128::from(cap.millicores) {
        return Ok(None);
    }
    let effective = format!(
        "the run would reserve {memory_mib} MiB and {millicores} millicores, and it allows at \
         most {} MiB and {} millicores",
        cap.memory_mib, cap.millicores
    );
    let refusal = match reserve {
        Some(reserve) => place.refusal(
            &reserve.site,
            Code::PolicyDenied,
            &format!("`reserve` is denied by the vetting host's policy: {effective}"),
        ),
        None => {
            let site = plan
                .class_site()
                .cloned()
                .unwrap_or_else(|| Site::new(place.entry, 0, 0));
            place.refusal(
                &site,
                Code::PolicyDenied,
                &format!(
                    "`class` is denied by the vetting host's policy: the {} class's default \
                     reservation exceeds its cap; {effective}",
                    class.name()
                ),
            )
        }
    };
    Ok(Some(refusal))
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
