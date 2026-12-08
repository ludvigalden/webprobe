//! The run's resource meters: the state the lease and the browser
//! teardown leave on the run, and the scopes built from it.
//!
//! A run is one scope, `G..R` (grant to release). A session cuts the
//! same interval into launch, one scope per command and a tail, from
//! cumulative readings taken at each boundary, so the parts sum to the
//! whole exactly.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use webprobe_driver::NetCounts;
use webprobe_report::{
    HttpMeters, MeterPeak, MeterReservation, Meters, NetMeters, OriginMeters, ReservationOrigin,
};

use crate::interrupt::Run;
use crate::lease::Slot;

static HTTP_REQUESTS: AtomicU64 = AtomicU64::new(0);
static HTTP_IN: AtomicU64 = AtomicU64::new(0);
static HTTP_OUT: AtomicU64 = AtomicU64::new(0);

/// One `http` request leaves: its request line, headers and body, in
/// bytes.
pub(crate) fn http_sent(bytes_out: u64) {
    HTTP_REQUESTS.fetch_add(1, Ordering::SeqCst);
    HTTP_OUT.fetch_add(bytes_out, Ordering::SeqCst);
}

/// One `http` answer arrives: status line, headers and body as read.
pub(crate) fn http_received(bytes_in: u64) {
    HTTP_IN.fetch_add(bytes_in, Ordering::SeqCst);
}

fn http_now() -> HttpMeters {
    HttpMeters::new(
        HTTP_REQUESTS.load(Ordering::SeqCst),
        HTTP_IN.load(Ordering::SeqCst),
        HTTP_OUT.load(Ordering::SeqCst),
    )
}

/// What the release left behind.
pub(crate) struct Closed {
    pub(crate) ended: Instant,
    pub(crate) cpu_usec: Option<u64>,
    pub(crate) peak_bytes: Option<u64>,
    pub(crate) peak_millicores: Option<u64>,
}

/// The meter state a run carries.
#[derive(Default)]
pub(crate) struct State {
    /// The grant instant, `G`.
    pub(crate) granted_at: Option<Instant>,
    /// Later requests granted ahead of this one while it waited.
    pub(crate) queue_bypassed: u64,
    pub(crate) reservation: Option<MeterReservation>,
    /// Set by the release, `R` and the scope's final counters.
    pub(crate) closed: Option<Closed>,
    /// The browser's network counter, read before its teardown.
    pub(crate) net_final: Option<NetCounts>,
    /// A session's closing reading, taken once its browser is reaped
    /// and before the release, so its summary and its `run.json` carry
    /// the same whole.
    pub(crate) session_end: Option<SessionEnd>,
}

/// A session's end of the grant: the final reading, the peaks, and the
/// time its commands spent between `accepted` and `result`.
pub(crate) struct SessionEnd {
    pub(crate) reading: Reading,
    pub(crate) peak: MeterPeak,
    pub(crate) command_wall_ms: u64,
}

/// The origin of a lease reservation figure.
pub(crate) fn origin_of(origin: webprobe_lease::Origin) -> ReservationOrigin {
    match origin {
        webprobe_lease::Origin::Default => ReservationOrigin::Default,
        webprobe_lease::Origin::Learned { .. } => ReservationOrigin::Learned,
        webprobe_lease::Origin::Declared => ReservationOrigin::Declared,
    }
}

/// A cumulative reading since `G`.
#[derive(Clone, Default)]
pub(crate) struct Reading {
    pub(crate) wall_ms: u64,
    pub(crate) cpu_usec: Option<u64>,
    pub(crate) net: Option<NetCounts>,
    pub(crate) http: HttpMeters,
}

impl Reading {
    /// The reading at `G`: nothing spent yet.
    pub(crate) fn start() -> Self {
        Self {
            wall_ms: 0,
            cpu_usec: Some(0),
            net: None,
            // The counters are the process's own and start at zero,
            // so no `http` step precedes the grant.
            http: HttpMeters::default(),
        }
    }
}

/// A live reading of the held grant; `net` is the browser's counter
/// now, or `None` where its engine declares none.
pub(crate) fn live_reading(run: &Run, net: Option<NetCounts>) -> Option<Reading> {
    let started = run.meters.granted_at?;
    let cpu_usec = match &run.lease {
        Slot::Granted(holding) => holding
            .grant
            .scope()
            .and_then(|scope| scope.cpu_usage_usec().ok()),
        _ => None,
    };
    Some(Reading {
        wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cpu_usec,
        net,
        http: http_now(),
    })
}

/// The grant's high-water marks so far.
pub(crate) fn live_peak(run: &Run) -> MeterPeak {
    match &run.lease {
        Slot::Granted(holding) => MeterPeak::new(
            holding
                .grant
                .scope()
                .and_then(|scope| scope.peak_bytes().ok()),
            holding.peak_millicores(),
        ),
        _ => MeterPeak::default(),
    }
}

/// The final reading, once the release has run.
pub(crate) fn closing_reading(run: &Run) -> Option<Reading> {
    let started = run.meters.granted_at?;
    let closed = run.meters.closed.as_ref()?;
    Some(Reading {
        wall_ms: u64::try_from(closed.ended.duration_since(started).as_millis())
            .unwrap_or(u64::MAX),
        cpu_usec: closed.cpu_usec,
        net: run.meters.net_final.clone(),
        http: http_now(),
    })
}

/// The meters of the interval `from..to`.
pub(crate) fn between(
    run: &Run,
    from: &Reading,
    to: &Reading,
    peak: MeterPeak,
    queue: (u64, u64),
    command_wall_ms: Option<u64>,
) -> Meters {
    let mut meters = Meters::unmeasured(queue.0, queue.1);
    meters.browser_wall_ms = Some(to.wall_ms.saturating_sub(from.wall_ms));
    meters.command_wall_ms = command_wall_ms;
    meters.reservation = run.meters.reservation;
    meters.cpu_usec = to
        .cpu_usec
        .zip(from.cpu_usec)
        .and_then(|(now, was)| now.checked_sub(was));
    meters.peak = peak;
    meters.net = to.net.as_ref().map(|now| {
        let spent = match &from.net {
            Some(was) => now.since(was),
            None => now.clone(),
        };
        let rows = spent
            .origins
            .iter()
            .map(|row| {
                OriginMeters::new(
                    row.origin.clone(),
                    row.requests,
                    row.failed,
                    row.bytes_in,
                    row.bytes_out,
                )
            })
            .collect();
        let vault = run.secrets.clone();
        NetMeters::capped(rows, &|origin: &str| vault.overlaps(origin))
    });
    meters.http_step = HttpMeters::new(
        to.http.requests.saturating_sub(from.http.requests),
        to.http.bytes_in.saturating_sub(from.http.bytes_in),
        to.http.bytes_out.saturating_sub(from.http.bytes_out),
    );
    meters
}

/// A run's meters, once its lease is released. With no grant held (a
/// lease timeout or refusal, or a verb that never queued) the browser
/// fields are `null` and the queue wait stays.
pub(crate) fn of_run(run: &Run) -> Meters {
    let queue = (run.queued_ms, run.meters.queue_bypassed);
    if let Some(end) = &run.meters.session_end {
        return between(
            run,
            &Reading::start(),
            &end.reading,
            end.peak,
            queue,
            Some(end.command_wall_ms),
        );
    }
    match closing_reading(run) {
        Some(to) => {
            let closed = run.meters.closed.as_ref();
            let peak = MeterPeak::new(
                closed.and_then(|closed| closed.peak_bytes),
                closed.and_then(|closed| closed.peak_millicores),
            );
            between(run, &Reading::start(), &to, peak, queue, None)
        }
        None => {
            // No grant was held, but the reservation the request asked
            // for was resolved before it queued.
            let mut meters = Meters::unmeasured(queue.0, queue.1);
            meters.reservation = run.meters.reservation;
            meters
        }
    }
}

/// The hook W6's `reset` command calls once it has torn pages and
/// contexts down: it closes the current command scope and returns its
/// meters, the counters left running so the next scope starts where
/// this one ended.
pub(crate) fn close_command_scope(
    run: &Run,
    previous: &Reading,
    net: Option<NetCounts>,
    command_wall_ms: u64,
) -> Option<(Reading, Meters)> {
    let now = live_reading(run, net)?;
    let meters = between(
        run,
        previous,
        &now,
        live_peak(run),
        (0, 0),
        Some(command_wall_ms),
    );
    Some((now, meters))
}
