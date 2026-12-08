//! The always-on network counter: requests, failures and bytes, per
//! origin, from the CDP network events the transport already carries.
//! It reads no body, writes no HAR and keeps no URL beyond the origin
//! it counts under.
//!
//! The counter sees an event only where `Network.enable` held for the
//! session the event belongs to, which the driver sends for every page
//! target it attaches.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;

/// The most distinct origins one counter tracks; origins past it fold
/// into one `other` row, so a page that fans out across thousands of
/// hosts never grows the counter without bound.
const ORIGIN_LIMIT: usize = 4096;

/// The origin an overflowing counter files the rest under. It has no
/// scheme, so it never collides with a real origin.
pub const OTHER: &str = "other";

/// How many requests may be in flight, between their request event and
/// their finish or failure, before the oldest is forgotten.
const IN_FLIGHT_LIMIT: usize = 65_536;

/// What one origin cost.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OriginCounts {
    pub origin: String,
    pub requests: u64,
    pub failed: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// A cumulative reading of the counter. Two readings subtract into the
/// cost of the interval between them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetCounts {
    pub requests: u64,
    pub failed: u64,
    /// The sum of `Network.loadingFinished.encodedDataLength`.
    pub bytes_in: u64,
    /// Method, URL, each header's name and value and four more, and
    /// the post data, summed over requests.
    pub bytes_out: u64,
    /// Every origin counted so far, in no particular order.
    pub origins: Vec<OriginCounts>,
}

impl NetCounts {
    /// What happened since `earlier`, a reading of the same counter.
    /// Origins that cost nothing since are left out.
    #[must_use]
    pub fn since(&self, earlier: &NetCounts) -> NetCounts {
        let before: HashMap<&str, &OriginCounts> = earlier
            .origins
            .iter()
            .map(|origin| (origin.origin.as_str(), origin))
            .collect();
        let origins = self
            .origins
            .iter()
            .filter_map(|now| {
                let was = before.get(now.origin.as_str());
                let spent = OriginCounts {
                    origin: now.origin.clone(),
                    requests: now.requests.saturating_sub(was.map_or(0, |w| w.requests)),
                    failed: now.failed.saturating_sub(was.map_or(0, |w| w.failed)),
                    bytes_in: now.bytes_in.saturating_sub(was.map_or(0, |w| w.bytes_in)),
                    bytes_out: now.bytes_out.saturating_sub(was.map_or(0, |w| w.bytes_out)),
                };
                let idle = spent.requests == 0
                    && spent.failed == 0
                    && spent.bytes_in == 0
                    && spent.bytes_out == 0;
                (!idle).then_some(spent)
            })
            .collect();
        NetCounts {
            requests: self.requests.saturating_sub(earlier.requests),
            failed: self.failed.saturating_sub(earlier.failed),
            bytes_in: self.bytes_in.saturating_sub(earlier.bytes_in),
            bytes_out: self.bytes_out.saturating_sub(earlier.bytes_out),
            origins,
        }
    }
}

#[derive(Default)]
struct State {
    totals: NetCounts,
    index: HashMap<String, usize>,
    /// The origin each live request was last seen under, by session and
    /// request id.
    inflight: HashMap<(String, String), String>,
}

/// The counter one transport owns.
#[derive(Default)]
pub struct NetCounter {
    state: Mutex<State>,
}

impl NetCounter {
    /// Count one event, when it is a network event worth counting.
    pub(crate) fn observe(&self, method: &str, session: Option<&str>, params: &Value) {
        match method {
            "Network.requestWillBeSent" => self.sent(session, params),
            "Network.loadingFinished" => self.settled(session, params, true),
            "Network.loadingFailed" => self.settled(session, params, false),
            _ => {}
        }
    }

    /// The counter as it stands.
    pub fn snapshot(&self) -> NetCounts {
        let state = self.lock();
        state.totals.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sent(&self, session: Option<&str>, params: &Value) {
        let Some(request) = params.get("request") else {
            return;
        };
        let Some(url) = request.get("url").and_then(Value::as_str) else {
            return;
        };
        let Some(origin) = origin_of(url) else {
            return;
        };
        let Some(id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let mut out = request
            .get("method")
            .and_then(Value::as_str)
            .map_or(0, str::len)
            + url.len();
        if let Some(headers) = request.get("headers").and_then(Value::as_object) {
            for (name, value) in headers {
                out += name.len() + value.as_str().map_or(0, str::len) + 4;
            }
        }
        out += request
            .get("postData")
            .and_then(Value::as_str)
            .map_or(0, str::len);
        let mut state = self.lock();
        state.totals.requests += 1;
        state.totals.bytes_out += out as u64;
        let row = row_of(&mut state, &origin);
        row.requests += 1;
        row.bytes_out += out as u64;
        if state.inflight.len() >= IN_FLIGHT_LIMIT {
            state.inflight.clear();
        }
        state.inflight.insert(
            (session.unwrap_or_default().to_owned(), id.to_owned()),
            origin,
        );
    }

    fn settled(&self, session: Option<&str>, params: &Value, finished: bool) {
        let Some(id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let mut state = self.lock();
        let Some(origin) = state
            .inflight
            .remove(&(session.unwrap_or_default().to_owned(), id.to_owned()))
        else {
            return;
        };
        if finished {
            let bytes = params
                .get("encodedDataLength")
                .and_then(Value::as_f64)
                .filter(|bytes| *bytes >= 0.0)
                .map_or(0, |bytes| bytes as u64);
            state.totals.bytes_in += bytes;
            row_of(&mut state, &origin).bytes_in += bytes;
        } else {
            state.totals.failed += 1;
            row_of(&mut state, &origin).failed += 1;
        }
    }
}

/// The row an origin is counted in, a new one while the limit allows
/// and the `other` row past it.
fn row_of<'a>(state: &'a mut State, origin: &str) -> &'a mut OriginCounts {
    let at = match state.index.get(origin) {
        Some(at) => *at,
        None => {
            let name = if state.totals.origins.len() >= ORIGIN_LIMIT {
                OTHER
            } else {
                origin
            };
            match state.index.get(name) {
                Some(at) => *at,
                None => {
                    state.totals.origins.push(OriginCounts {
                        origin: name.to_owned(),
                        ..OriginCounts::default()
                    });
                    let at = state.totals.origins.len() - 1;
                    state.index.insert(name.to_owned(), at);
                    at
                }
            }
        }
    };
    &mut state.totals.origins[at]
}

/// The origin of an `http` or `https` URL as the browser requested it:
/// `scheme://host[:port]`, lowercase, the default port omitted, an IPv6
/// host bracketed, no userinfo, path or query. Any other URL has none.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => "80",
        "https" => "443",
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    let (host, port) = match host_port.strip_prefix('[') {
        Some(inner) => {
            let (address, after) = inner.split_once(']')?;
            (
                format!("[{address}]"),
                after.strip_prefix(':').unwrap_or(""),
            )
        }
        None => match host_port.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), port),
            None => (host_port.to_owned(), ""),
        },
    };
    if host.is_empty() || host == "[]" {
        return None;
    }
    let host = host.to_ascii_lowercase();
    if port.is_empty() || port == default {
        Some(format!("{scheme}://{host}"))
    } else {
        Some(format!("{scheme}://{host}:{port}"))
    }
}
