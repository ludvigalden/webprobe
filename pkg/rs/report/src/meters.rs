//! The resource meters of a scope: what a run, a session launch or one
//! session command cost the host, in fields a billing host reads
//! without parsing prose.
//!
//! A value webprobe did not or could not measure is `null`, never `0`.
//! A measured zero is `0`.

use crate::event::Value;

/// The meters' own version; it rises only with an additive change.
pub const METERS_SCHEMA: i64 = 1;

/// How many origins `net.by_origin` names before the rest are summed
/// into `other`.
pub const BY_ORIGIN_CAP: usize = 16;

/// The row the origins past the cap are summed into. It has no scheme,
/// so it never collides with an origin.
pub const OTHER_ORIGIN: &str = "other";

/// What an origin that overlaps a secret is written as.
pub const REDACTED_ORIGIN: &str = "«redacted»";

/// Where a reservation figure came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationOrigin {
    Default,
    Learned,
    Declared,
}

impl ReservationOrigin {
    pub fn spelling(self) -> &'static str {
        match self {
            ReservationOrigin::Default => "default",
            ReservationOrigin::Learned => "learned",
            ReservationOrigin::Declared => "declared",
        }
    }
}

/// How `net` was counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetCounted {
    CdpNetworkEvents,
    Unavailable,
}

impl NetCounted {
    pub fn spelling(self) -> &'static str {
        match self {
            NetCounted::CdpNetworkEvents => "cdp-network-events",
            NetCounted::Unavailable => "unavailable",
        }
    }
}

/// The memory and CPU the grant reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MeterReservation {
    pub mem_mib: u64,
    pub millicores: u64,
    /// Where the memory figure came from.
    pub origin: ReservationOrigin,
    /// Where the CPU figure came from.
    pub cpu_origin: ReservationOrigin,
}

impl MeterReservation {
    pub fn new(
        mem_mib: u64,
        millicores: u64,
        origin: ReservationOrigin,
        cpu_origin: ReservationOrigin,
    ) -> Self {
        Self {
            mem_mib,
            millicores,
            origin,
            cpu_origin,
        }
    }
}

/// High-water marks since the grant, read at the scope's end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MeterPeak {
    pub mem_bytes: Option<u64>,
    pub cpu_millicores_smoothed: Option<u64>,
}

impl MeterPeak {
    pub fn new(mem_bytes: Option<u64>, cpu_millicores_smoothed: Option<u64>) -> Self {
        Self {
            mem_bytes,
            cpu_millicores_smoothed,
        }
    }
}

/// What one origin cost.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OriginMeters {
    pub origin: String,
    pub requests: u64,
    pub failed: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl OriginMeters {
    pub fn new(
        origin: impl Into<String>,
        requests: u64,
        failed: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Self {
        Self {
            origin: origin.into(),
            requests,
            failed,
            bytes_in,
            bytes_out,
        }
    }
}

/// The browser's network cost in a scope.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetMeters {
    pub requests: u64,
    pub failed: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub by_origin: Vec<OriginMeters>,
}

impl NetMeters {
    /// The meters of `rows`, summed into the totals: the top
    /// [`BY_ORIGIN_CAP`] by bytes in (then requests, then origin name)
    /// and, past them, one `other` row. An origin for which
    /// `overlaps_secret` holds is written as [`REDACTED_ORIGIN`].
    pub fn capped(rows: Vec<OriginMeters>, overlaps_secret: &dyn Fn(&str) -> bool) -> Self {
        let mut net = NetMeters {
            requests: 0,
            failed: 0,
            bytes_in: 0,
            bytes_out: 0,
            by_origin: Vec::new(),
        };
        for row in &rows {
            net.requests += row.requests;
            net.failed += row.failed;
            net.bytes_in += row.bytes_in;
            net.bytes_out += row.bytes_out;
        }
        let (mut rest, mut rows): (Vec<_>, Vec<_>) =
            rows.into_iter().partition(|row| row.origin == OTHER_ORIGIN);
        for row in &mut rows {
            if overlaps_secret(&row.origin) {
                row.origin = REDACTED_ORIGIN.to_owned();
            }
        }
        // Every origin that overlaps a secret reads the same, so they
        // are one row: two would tell a reader which differ.
        let mut merged: Vec<OriginMeters> = Vec::new();
        for row in rows {
            match merged
                .iter_mut()
                .find(|kept| row.origin == REDACTED_ORIGIN && kept.origin == REDACTED_ORIGIN)
            {
                Some(kept) => {
                    kept.requests += row.requests;
                    kept.failed += row.failed;
                    kept.bytes_in += row.bytes_in;
                    kept.bytes_out += row.bytes_out;
                }
                None => merged.push(row),
            }
        }
        let mut rows = merged;
        rows.sort_by(|a, b| {
            b.bytes_in
                .cmp(&a.bytes_in)
                .then(b.requests.cmp(&a.requests))
                .then(a.origin.cmp(&b.origin))
        });
        rest.extend(rows.split_off(rows.len().min(BY_ORIGIN_CAP)));
        net.by_origin = rows;
        if !rest.is_empty() {
            let mut other = OriginMeters::new(OTHER_ORIGIN, 0, 0, 0, 0);
            for row in rest {
                other.requests += row.requests;
                other.failed += row.failed;
                other.bytes_in += row.bytes_in;
                other.bytes_out += row.bytes_out;
            }
            net.by_origin.push(other);
        }
        net
    }
}

/// What `http` steps cost, counted in webprobe's own client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpMeters {
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl HttpMeters {
    pub fn new(requests: u64, bytes_in: u64, bytes_out: u64) -> Self {
        Self {
            requests,
            bytes_in,
            bytes_out,
        }
    }
}

/// One scope's meters.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Meters {
    pub queued_ms: u64,
    pub queue_bypassed: u64,
    pub browser_wall_ms: Option<u64>,
    pub command_wall_ms: Option<u64>,
    pub reservation: Option<MeterReservation>,
    pub cpu_usec: Option<u64>,
    pub peak: MeterPeak,
    pub net: Option<NetMeters>,
    pub http_step: HttpMeters,
}

impl Meters {
    /// A scope that measured nothing: every figure `null` or zero.
    pub fn unmeasured(queued_ms: u64, queue_bypassed: u64) -> Self {
        Self {
            queued_ms,
            queue_bypassed,
            browser_wall_ms: None,
            command_wall_ms: None,
            reservation: None,
            cpu_usec: None,
            peak: MeterPeak::default(),
            net: None,
            http_step: HttpMeters::default(),
        }
    }

    /// The charge: the reservation's memory times the scope's browser
    /// wall time, `null` when either is, or the product overflows.
    pub fn mem_mib_ms(&self) -> Option<u64> {
        self.reservation
            .zip(self.browser_wall_ms)
            .and_then(|(reservation, wall)| reservation.mem_mib.checked_mul(wall))
    }

    /// How `net` was counted.
    pub fn net_counted(&self) -> NetCounted {
        if self.net.is_some() {
            NetCounted::CdpNetworkEvents
        } else {
            NetCounted::Unavailable
        }
    }

    /// The meters as the wire writes them, keys in contract order.
    pub fn value(&self) -> Value {
        let number = |value: u64| Value::int(i64::try_from(value).unwrap_or(i64::MAX));
        let optional = |value: Option<u64>| value.map_or(Value::Null, number);
        let reservation = self.reservation.map_or(Value::Null, |reservation| {
            Value::Map(vec![
                ("mem_mib".to_owned(), number(reservation.mem_mib)),
                ("millicores".to_owned(), number(reservation.millicores)),
                (
                    "origin".to_owned(),
                    Value::str(reservation.origin.spelling()),
                ),
                (
                    "cpu_origin".to_owned(),
                    Value::str(reservation.cpu_origin.spelling()),
                ),
            ])
        });
        let net = self.net.as_ref().map_or(Value::Null, |net| {
            Value::Map(vec![
                ("requests".to_owned(), number(net.requests)),
                ("failed".to_owned(), number(net.failed)),
                ("bytes_in".to_owned(), number(net.bytes_in)),
                ("bytes_out".to_owned(), number(net.bytes_out)),
                (
                    "by_origin".to_owned(),
                    Value::List(
                        net.by_origin
                            .iter()
                            .map(|origin| {
                                Value::Map(vec![
                                    ("origin".to_owned(), Value::str(origin.origin.clone())),
                                    ("requests".to_owned(), number(origin.requests)),
                                    ("failed".to_owned(), number(origin.failed)),
                                    ("bytes_in".to_owned(), number(origin.bytes_in)),
                                    ("bytes_out".to_owned(), number(origin.bytes_out)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ])
        });
        Value::Map(vec![
            ("schema".to_owned(), Value::int(METERS_SCHEMA)),
            ("queued_ms".to_owned(), number(self.queued_ms)),
            ("queue_bypassed".to_owned(), number(self.queue_bypassed)),
            ("browser_wall_ms".to_owned(), optional(self.browser_wall_ms)),
            ("command_wall_ms".to_owned(), optional(self.command_wall_ms)),
            ("reservation".to_owned(), reservation),
            ("mem_mib_ms".to_owned(), optional(self.mem_mib_ms())),
            ("cpu_usec".to_owned(), optional(self.cpu_usec)),
            (
                "peak".to_owned(),
                Value::Map(vec![
                    ("mem_bytes".to_owned(), optional(self.peak.mem_bytes)),
                    (
                        "cpu_millicores_smoothed".to_owned(),
                        optional(self.peak.cpu_millicores_smoothed),
                    ),
                ]),
            ),
            (
                "net_counted".to_owned(),
                Value::str(self.net_counted().spelling()),
            ),
            ("net".to_owned(), net),
            (
                "http_step".to_owned(),
                Value::Map(vec![
                    ("requests".to_owned(), number(self.http_step.requests)),
                    ("bytes_in".to_owned(), number(self.http_step.bytes_in)),
                    ("bytes_out".to_owned(), number(self.http_step.bytes_out)),
                ]),
            ),
        ])
    }
}
