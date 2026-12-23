//! The run summary: emitted once, last, from the same run the verdict
//! was computed from.

use std::path::PathBuf;

use crate::code::Code;
use crate::event::Value;
use crate::outcome::{Condition, Counts, Purpose, Run, Status, Step, Unclassifiable, Verdict};
use crate::progress::QueueOutcome;
use crate::record::{ArtifactKind, Capture, Elision, EvalSource, Limitation, NotRunCause};

/// The lease grant the run executed under.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Grant {
    pub id: String,
    pub reservation: String,
    pub peak_mem_mib: u64,
    /// Smoothed CPU share in thousandths of one core.
    pub cpu_smoothed_permille: u32,
}

/// The secret leak scan's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LeakScan {
    Clean,
    Hit(u32),
    NotApplicable,
}

/// The browser a run resolved, as its record is self-describing: the
/// engine family and the build's version. Each is `None` where it is
/// not known, as for a binary named by an override; nothing is guessed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BrowserId {
    pub engine: Option<String>,
    pub version: Option<String>,
}

impl BrowserId {
    pub fn new(engine: Option<String>, version: Option<String>) -> Self {
        Self { engine, version }
    }
}

/// Run facts the outcome model does not hold: identity, timing, grant
/// and evidence locations. Leak fields stay `None` until the leak scan
/// fills them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunMeta {
    /// The grant ULID.
    pub runid: String,
    pub class: Option<String>,
    /// Where the class came from: declared, default or command line.
    pub class_source: Option<String>,
    pub duration_ms: u64,
    pub queued_ms: u64,
    /// How the queue ended; `None` when the verb never queued.
    pub queue_outcome: Option<QueueOutcome>,
    pub grant: Option<Grant>,
    /// Absolute path.
    pub artifact_dir: Option<PathBuf>,
    pub input_sha256: Option<String>,
    pub leak_scan: Option<LeakScan>,
    /// How many secrets were bound; never their names or values.
    pub secrets_bound: Option<u32>,
    /// The reused profile's jar, names and domains only, never values:
    /// what a persistent profile carried out of the run. `None` for
    /// every run that reused no profile.
    pub jar_fingerprint: Option<Vec<String>>,
    /// The resolved browser, where the verb has it at hand (a session
    /// does); the run verb fills it where the run is decided.
    pub browser: Option<BrowserId>,
}

/// The run-level tallies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tally {
    pub checks: Counts,
    pub steps: usize,
    pub captures: usize,
}

/// Not-run checks by cause. `unattributed` counts those whose record
/// named no cause, so the total always matches the not-run count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotRunCounts {
    pub branch: usize,
    pub aborted_page: usize,
    pub bail: usize,
    pub unattributed: usize,
}

/// The four elision counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ElisionCounts {
    pub duration_waits: usize,
    pub duration_wait_ms: u64,
    pub optional_misses: usize,
    /// Every eval use, `init-script` installations included.
    pub eval_uses: usize,
    pub init_scripts: usize,
    pub cells_skipped: usize,
    pub cells: usize,
}

/// One declared elision and the record it was declared on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Declared {
    pub seq: u64,
    /// The step path, or the cell id for a skipped cell.
    pub path: String,
    pub elision: Elision,
}

/// One matrix cell's outcome. Its vacuity is reported, never exited on:
/// vacuity decides the code at run level only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CellReport {
    pub seq: u64,
    pub id: String,
    pub status: Status,
    pub elision: Option<Elision>,
    pub checks: Counts,
    pub vacuous: bool,
}

/// One element of the capture manifest: a capture that executed and
/// bound a value.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct CaptureEntry {
    pub name: String,
    pub kind: String,
    pub step: String,
    /// The step record's sequence number; `None` in a session for a
    /// step the level filter kept off the wire, whose identity is then
    /// its `step` path, name and `rel`.
    pub seq: Option<u64>,
    /// The file relative to the run tree; `None` when inline or
    /// withheld.
    pub rel: Option<String>,
    pub sha256: Option<String>,
    pub bytes: u64,
    /// The redacted value when not saved; `None` when saved or withheld.
    pub inline: Option<Value>,
    pub media_type: Option<String>,
    pub secret: bool,
}

/// The run summary.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Summary {
    pub runid: String,
    pub exit_code: u8,
    pub exit_name: &'static str,
    pub precedence_reason: String,
    pub class: Option<String>,
    pub class_source: Option<String>,
    pub counts: Tally,
    /// What the document declared it is for.
    pub purpose: Purpose,
    /// Required captures that executed: a read with `as=`, a
    /// `download`, a `screenshot as=` or an `http save-body=#true`, none
    /// of them `optional`.
    pub captures_executed: usize,
    pub not_run: NotRunCounts,
    pub elisions: ElisionCounts,
    pub declared: Vec<Declared>,
    pub cells: Vec<CellReport>,
    pub limits: Vec<Limitation>,
    /// Records flagged `suspect-zero-duration`, by event number.
    pub suspect_zero_duration: Vec<u64>,
    pub duration_ms: u64,
    pub queued_ms: u64,
    pub queue_outcome: Option<QueueOutcome>,
    pub grant: Option<Grant>,
    pub artifact_dir: Option<PathBuf>,
    pub input_sha256: Option<String>,
    pub leak_scan: Option<LeakScan>,
    pub secrets_bound: Option<u32>,
    /// The reused profile's jar fingerprint, names and domains only.
    pub jar_fingerprint: Option<Vec<String>>,
    /// The capture manifest, ascending by event number.
    pub captures: Vec<CaptureEntry>,
    /// The run's resource meters; filled where the run is decided,
    /// once the grant is released (`VerdictRecord::set_meters`).
    pub meters: Option<crate::meters::Meters>,
    /// The memoisation key, `null` where no sound key exists; filled
    /// where the run is decided (`VerdictRecord::set_cache_key`).
    pub cache_key: Option<String>,
    /// The resolved browser's engine and version, `None` where the
    /// verb resolved no browser; filled where the run is decided
    /// (`VerdictRecord::set_browser`).
    pub browser: Option<BrowserId>,
}

impl RunMeta {
    /// The meta a session's whole-run summary runs under: identity,
    /// timing, the queue outcome and the artifacts' home. The run
    /// verb fills its own fields directly; the leak and secret counts
    /// arrive later, mutation-style.
    pub fn session(
        runid: String,
        class: Option<String>,
        class_source: Option<String>,
        duration_ms: u64,
        queued_ms: u64,
        queue_outcome: Option<QueueOutcome>,
        artifact_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            runid,
            class,
            class_source,
            duration_ms,
            queued_ms,
            queue_outcome,
            grant: None,
            artifact_dir,
            input_sha256: None,
            leak_scan: None,
            secrets_bound: None,
            jar_fingerprint: None,
            browser: None,
        }
    }
}

impl Run {
    /// The summary for this run, with the verdict computed alongside it.
    pub fn summary(&self, meta: RunMeta) -> Result<(Verdict, Summary), Unclassifiable> {
        let verdict = self.verdict()?;
        if let Some(scan) = meta.leak_scan {
            let agrees = match scan {
                LeakScan::Hit(hits) => hits == self.leak_hit_count() && hits > 0,
                LeakScan::Clean | LeakScan::NotApplicable => self.leak_hit_count() == 0,
            };
            if !agrees {
                return Err(Unclassifiable::LeakScan);
            }
        }

        if let Some(outcome) = meta.queue_outcome
            && !self.queue_outcome_agrees(outcome)
        {
            return Err(Unclassifiable::QueueOutcome);
        }

        let mut not_run = NotRunCounts::default();
        let mut elisions = ElisionCounts {
            cells: self.cells().len(),
            ..ElisionCounts::default()
        };
        let mut declared = Vec::new();
        let mut captures = 0;
        let mut manifest = Vec::new();
        let mut suspect = Vec::new();
        for step in self.steps() {
            if let Some(capture) = &step.detail().capture {
                captures += 1;
                manifest.push(entry(step, capture));
            }
            if step.suspect_zero_duration() {
                suspect.push(step.seq());
            }
            if step.check().is_some() && step.status() == Status::NotRun {
                match step.not_run_cause() {
                    Some(NotRunCause::Branch) => not_run.branch += 1,
                    Some(NotRunCause::AbortedPage) => not_run.aborted_page += 1,
                    Some(NotRunCause::Bail) => not_run.bail += 1,
                    None => not_run.unattributed += 1,
                }
            }
            for elision in step.elisions() {
                count(&mut elisions, elision);
                declared.push(Declared {
                    seq: step.seq(),
                    path: step.detail().path.clone(),
                    elision: elision.clone(),
                });
            }
        }

        let mut cells = Vec::new();
        for (index, cell) in self.cells().iter().enumerate() {
            let elision = cell.elision();
            if let Some(elision) = &elision {
                count(&mut elisions, elision);
                declared.push(Declared {
                    seq: cell.seq(),
                    path: cell.id(),
                    elision: elision.clone(),
                });
            }
            let inside: Vec<_> = self
                .steps()
                .iter()
                .filter(|step| step.cell() == Some(index))
                .cloned()
                .collect();
            let has = |status| inside.iter().any(|step| step.status() == status);
            let ran = elision.is_none();
            let status = if !ran {
                Status::NotRun
            } else if has(Status::Error) {
                Status::Error
            } else if has(Status::Fail) {
                Status::Fail
            } else {
                Status::Ok
            };
            let checks = Run::from_steps(inside).counts();
            cells.push(CellReport {
                seq: cell.seq(),
                id: cell.id(),
                status,
                elision,
                checks,
                vacuous: ran && checks.executed() == 0,
            });
        }
        declared.sort_by_key(|entry| entry.seq);

        let summary = Summary {
            runid: meta.runid,
            exit_code: verdict.exit().code(),
            exit_name: verdict.exit().name(),
            precedence_reason: verdict.precedence_reason(),
            class: meta.class,
            class_source: meta.class_source,
            counts: Tally {
                checks: self.counts(),
                steps: self.steps().len(),
                captures,
            },
            purpose: self.purpose(),
            captures_executed: self.captures_executed(),
            not_run,
            elisions,
            declared,
            cells,
            limits: self.limitations().to_vec(),
            suspect_zero_duration: suspect,
            duration_ms: meta.duration_ms,
            queued_ms: meta.queued_ms,
            queue_outcome: meta.queue_outcome,
            grant: meta.grant,
            artifact_dir: meta.artifact_dir,
            input_sha256: meta.input_sha256,
            leak_scan: meta.leak_scan,
            secrets_bound: meta.secrets_bound,
            jar_fingerprint: meta.jar_fingerprint,
            captures: manifest,
            meters: None,
            cache_key: None,
            browser: meta.browser,
        };
        Ok((verdict, summary))
    }
}

impl Run {
    /// A refused or timed-out queue is an infra verdict, so the run must
    /// carry the matching condition; a grant never sits beside a lease
    /// timeout.
    fn queue_outcome_agrees(&self, outcome: QueueOutcome) -> bool {
        let timeout = self
            .conditions()
            .contains(&Condition::Infra(Code::LeaseTimeout));
        match outcome {
            QueueOutcome::Granted => !timeout,
            QueueOutcome::Timeout => timeout,
            QueueOutcome::Refused => {
                !timeout
                    && self
                        .conditions()
                        .iter()
                        .any(|condition| matches!(condition, Condition::Infra(_)))
            }
        }
    }
}

impl CaptureEntry {
    /// The manifest element of one step record, when it captured.
    pub fn of(step: &Step) -> Option<Self> {
        step.detail()
            .capture
            .as_ref()
            .map(|capture| entry(step, capture))
    }
}

/// The manifest element of one capturing step. A file-valued capture
/// points at the step's own artifact; a withheld one nulls `rel`,
/// `sha256` and `inline` together.
fn entry(step: &Step, capture: &Capture) -> CaptureEntry {
    let detail = step.detail();
    let file = detail.artifacts.iter().find(|artifact| {
        matches!(
            artifact.kind,
            ArtifactKind::Capture
                | ArtifactKind::Screenshot
                | ArtifactKind::Download
                | ArtifactKind::FetchBody
        )
    });
    let (rel, sha256, bytes, media_type, inline) = match file {
        Some(artifact) => (
            Some(artifact.rel.clone()),
            Some(artifact.sha256.clone()),
            if capture.described {
                capture.bytes
            } else {
                artifact.bytes
            },
            capture
                .media_type
                .clone()
                .or_else(|| artifact.media_type.clone()),
            None,
        ),
        None if capture.withheld => (None, None, capture.bytes, capture.media_type.clone(), None),
        None => (
            None,
            None,
            capture.bytes,
            capture.media_type.clone(),
            capture.inline.clone(),
        ),
    };
    CaptureEntry {
        name: capture.name.clone(),
        kind: capture.kind.clone(),
        step: detail.path.clone(),
        seq: Some(step.seq()),
        rel,
        sha256,
        bytes,
        inline,
        media_type,
        secret: capture.secret,
    }
}

impl Run {
    /// The elisions its steps declared, counted.
    pub fn elision_counts(&self) -> ElisionCounts {
        let mut counts = ElisionCounts::default();
        for elision in self.steps().iter().flat_map(crate::Step::elisions) {
            count(&mut counts, elision);
        }
        counts
    }
}

fn count(counts: &mut ElisionCounts, elision: &Elision) {
    match elision {
        Elision::DurationWait { ms, .. } => {
            counts.duration_waits += 1;
            counts.duration_wait_ms = counts.duration_wait_ms.saturating_add(*ms);
        }
        Elision::OptionalMiss { .. } => counts.optional_misses += 1,
        Elision::MatrixCellSkipped { .. } => counts.cells_skipped += 1,
        Elision::Eval { source, .. } => {
            counts.eval_uses += 1;
            if *source == EvalSource::InitScript {
                counts.init_scripts += 1;
            }
        }
    }
}
