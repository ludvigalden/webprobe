//! The run's lease: the process's one ledger, the slot a signal finds
//! the lease in, the one release every exit path calls, the held-grant
//! sampler, and the mapping of lease failures onto the exit table.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use webprobe_lease::{
    Error, Folded, Grant, HOLDER_POLL_MS, LearnKey, Ledger, Sample, Standing, Ticket,
};
use webprobe_report::{Code, Exit};

use crate::Failure;
use crate::interrupt::{self, Run, Shared};

/// Lease refusal spellings with no row in the report code table. Each
/// exits 4 as an uncoded infrastructure failure; a structural fixture
/// holds every lease spelling to exactly one of the table or this list.
pub(crate) const UNCODED: &[&str] = &[
    "ledger-override-invalid",
    "budget-override-invalid",
    "ledger-fence-timeout",
    "lock-held",
    "ledger-never-unlink",
    "lock-missing",
    "ledger-invalid-id",
    "ledger-io",
    "ledger-id-not-issued",
    "ledger-id-exhausted",
    "ledger-entropy",
    "ledger-clock",
    "ledger-record-invalid",
    "ledger-record-truncated",
    "ledger-record-version",
    "under-reserve",
    "lease-request-invalid",
    "ledger-ticket-lost",
    "scope-teardown-failed",
    "launch-failed",
];

static LEDGER: OnceLock<Ledger> = OnceLock::new();

/// The process's ledger, located once. Lease handles borrow it for the
/// whole process, so the run state the watcher shares can hold them.
pub(crate) fn ledger() -> Result<&'static Ledger, Error> {
    if let Some(ledger) = LEDGER.get() {
        return Ok(ledger);
    }
    let located = webprobe_lease::locate()?;
    Ok(LEDGER.get_or_init(|| located))
}

/// A lease failure on the exit table: a spelling the report table names
/// takes that code when it is an infrastructure code; every other one,
/// including spellings this build does not know, exits 4 uncoded.
pub(crate) fn lease_failure(error: Error) -> Failure {
    let text = error.to_string();
    let coded = Code::ALL
        .iter()
        .copied()
        .find(|code| code.spelling() == error.code() && code.class() == Exit::Infra);
    match coded {
        Some(code) => {
            let detail = text
                .strip_prefix(&format!("{}: ", error.code()))
                .unwrap_or(&text);
            Failure::coded(code, detail.to_owned())
        }
        None if UNCODED.contains(&error.code()) => Failure::infra(format!("ledger: {text}")),
        // A spelling newer than this build still exits 4, by name.
        None => Failure::infra(format!("ledger: unclassified: {text}")),
    }
}

/// Where the run's lease stands.
pub(crate) enum Slot {
    None,
    Queued(Box<Ticket<'static>>),
    Granted(Box<Holding>),
}

/// A held grant and what its sampler measured.
pub(crate) struct Holding {
    pub(crate) grant: Grant<'static>,
    /// The learned-peaks key the release folds into, for a run that
    /// executed.
    learn: LearnKey,
    /// The scope's CPU counter at the last sample, and when.
    last: Option<(u64, u64)>,
    /// `None` until two samples span a positive interval.
    peak_millicores: Option<u64>,
}

impl Holding {
    /// The sampler's smoothed CPU peak so far, in millicores.
    pub(crate) fn peak_millicores(&self) -> Option<u64> {
        self.peak_millicores
    }

    pub(crate) fn new(grant: Grant<'static>, learn: LearnKey) -> Self {
        Self {
            grant,
            learn,
            last: None,
            peak_millicores: None,
        }
    }
}

/// Record a failure the run must report; the first is kept and later
/// ones join its message.
pub(crate) fn fault(run: &mut Run, failure: Failure) {
    // A fault must also reach a driver wait in flight: the token trips
    // beside the flag, and the walk folds the fault in when the wait
    // returns.
    run.cancel.trip(webprobe_driver::CancelState::Cancel);
    match &mut run.fault {
        Some(first) => {
            first.message = format!("{}; also {}", first.message, failure.message);
        }
        None => run.fault = Some(failure),
    }
}

/// Record lease progress events into the run tree and keep them for the
/// terminal. An event with no report form fails the run.
pub(crate) fn record(run: &mut Run, progress: Vec<webprobe_lease::Progress>) {
    for one in progress {
        if matches!(
            one,
            webprobe_lease::Progress::Queue(webprobe_lease::QueueEvent::Backfilled { .. })
        ) {
            run.meters.queue_bypassed += 1;
        }
        match crate::progress_event(&one) {
            Ok(event) => {
                if let Some(recorder) = run.recorder.as_mut() {
                    // The recorder's terminal discards; only redaction can
                    // fail, and no secret is bound before steps run.
                    let _ = recorder.emit(event.clone());
                }
                run.pending.push(event);
            }
            Err(unmapped) => fault(run, Failure::infra(format!("lease progress: {unmapped}"))),
        }
    }
}

/// Release whatever the slot holds, once: a ticket leaves the queue; a
/// grant ends its scope, records its peaks, deletes its record and
/// removes the scope. A failure is recorded as a fault and returned as
/// a message. The lock files stay.
pub(crate) fn release_lease(run: &mut Run) -> Vec<String> {
    let mut progress = Vec::new();
    let mut said = Vec::new();
    let failed =
        match std::mem::replace(&mut run.lease, Slot::None) {
            Slot::None => None,
            Slot::Queued(ticket) => {
                // Interrupted while waiting: the wait is recorded, with
                // no queue outcome, since none was reached.
                if let (Ok(now), Some(provenance)) =
                    (webprobe_lease::now_ms(), run.provenance.as_mut())
                {
                    provenance.set_queued_ms(now.saturating_sub(ticket.requested_at_ms()));
                }
                (*ticket).withdraw().err()
            }
            Slot::Granted(holding) => {
                let Holding {
                    grant,
                    learn,
                    peak_millicores,
                    ..
                } = *holding;
                match grant.release(&mut |p| progress.push(p.clone())) {
                    Ok(released) => {
                        run.meters.closed = Some(crate::meters::Closed {
                            ended: std::time::Instant::now(),
                            cpu_usec: released.cpu_usec,
                            peak_bytes: released.peak_bytes,
                            peak_millicores,
                        });
                        if let Some(provenance) = run.provenance.as_mut() {
                            provenance.set_memory_peak(released.peak_bytes);
                        }
                        // A run that never executed taught nothing: its
                        // near-zero peaks would understate the next one.
                        let sample = released.peak_bytes.zip(peak_millicores).and_then(
                            |(bytes, millicores)| Sample::new(bytes.div_ceil(1 << 20), millicores),
                        );
                        // Nor did one whose browser ran elsewhere.
                        match (run.executed && run.attached.is_none(), sample) {
                            (true, Some(sample)) => fold(&learn, sample, &mut said).err(),
                            _ => None,
                        }
                    }
                    Err(error) => Some(error),
                }
            }
        };
    record(run, progress);
    let Some(error) = failed else {
        return said;
    };
    let failure = lease_failure(error);
    said.push(failure.message.clone());
    fault(run, failure);
    said
}

/// Fold an executed run's peaks into its learned record. A record left
/// as found is said, never fatal; a failed fold fails the run.
fn fold(key: &LearnKey, sample: Sample, said: &mut Vec<String>) -> Result<(), Error> {
    let now = webprobe_lease::now_ms()?;
    if let Folded::Kept(ignored) = ledger()?.learn_at_release(key, sample, now)? {
        said.push(ignored.to_string());
    }
    Ok(())
}

/// Fold a recorded fault into the run's verdict: infra outranks every
/// lower code, and a higher one keeps its exit and names it.
pub(crate) fn fold_fault(run: &mut Run) {
    let Some(failure) = run.fault.take() else {
        return;
    };
    run.verdict = Some(match run.verdict.take() {
        Some(decided) => crate::amended(&decided, "lease", failure.code, &failure.message),
        None => failure.verdict_record(run.verb),
    });
}

/// One held-grant round under the run lock: the holder check (which
/// also advances the shared CPU history and enforces the scope's
/// memory bound) and a sample of the scope's own CPU counter. Returns
/// whether sampling continues; any failure is a fault and stops it.
pub(crate) fn sample(run: &mut Run) -> bool {
    let Slot::Granted(holding) = &mut run.lease else {
        return false;
    };
    let mut progress = Vec::new();
    let sampled = sample_holding(holding, &mut progress);
    let peak = holding.peak_millicores;
    record(run, progress);
    match sampled {
        Ok(()) => {
            if let (Some(peak), Some(provenance)) = (peak, run.provenance.as_mut()) {
                provenance.set_cpu_peak(peak);
            }
            true
        }
        Err(failure) => {
            fault(run, failure);
            false
        }
    }
}

fn sample_holding(
    holding: &mut Holding,
    progress: &mut Vec<webprobe_lease::Progress>,
) -> Result<(), Failure> {
    let now = webprobe_lease::now_ms().map_err(lease_failure)?;
    match holding.grant.keep(now, &mut |p| progress.push(p.clone())) {
        Ok(Standing::Held) => {}
        Ok(_) => {
            return Err(Failure::infra(format!(
                "lease-revoked: grant {} is no longer held",
                holding.grant.id()
            )));
        }
        Err(error) => return Err(lease_failure(error)),
    }
    let Some(scope) = holding.grant.scope() else {
        return Ok(());
    };
    let usage = scope.cpu_usage_usec().map_err(lease_failure)?;
    if let Some((before, at)) = holding.last
        && now > at
    {
        // usec per ms is thousandths of a core; a counter that went
        // backwards restarts the series instead of reading as zero.
        if let Some(spent) = usage.checked_sub(before) {
            let rate = u128::from(spent).div_ceil(u128::from(now - at));
            let rate = u64::try_from(rate).unwrap_or(u64::MAX);
            holding.peak_millicores = Some(holding.peak_millicores.map_or(rate, |p| p.max(rate)));
        }
    }
    holding.last = Some((usage, now));
    Ok(())
}

/// The held-grant sampler: a round every [`HOLDER_POLL_MS`] while the
/// slot holds a grant. It ends when told to, when the grant leaves the
/// slot, or at its first failure.
pub(crate) struct Sampler {
    stop: std::sync::Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

/// How often the sampler checks whether it was told to stop.
const STOP_POLL_MS: u64 = 50;

impl Sampler {
    pub(crate) fn start(shared: &Shared) -> Result<Self, Failure> {
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let told = std::sync::Arc::clone(&stop);
        let watched = std::sync::Arc::clone(shared);
        let thread = std::thread::Builder::new()
            .name("webprobe-sampler".to_owned())
            .spawn(move || {
                loop {
                    let mut waited = 0;
                    while waited < HOLDER_POLL_MS {
                        if told.load(Ordering::SeqCst) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(STOP_POLL_MS));
                        waited += STOP_POLL_MS;
                    }
                    if !sample(&mut interrupt::lock(&watched)) {
                        return;
                    }
                }
            })
            .map_err(|error| Failure::infra(format!("sampler: the thread: {error}")))?;
        Ok(Self { stop, thread })
    }

    /// Stop and wait for the sampler. Never call it holding the run
    /// lock: the sampler takes it for each round.
    pub(crate) fn stop(self) -> Result<(), Failure> {
        self.stop.store(true, Ordering::SeqCst);
        self.thread
            .join()
            .map_err(|_| Failure::infra("sampler: the thread panicked".to_owned()))
    }
}
