//! The run-wide HAR recorder: the browser's own network events,
//! drained once at the run's end into one HAR 1.2 document.

use std::collections::BTreeMap;
use std::sync::mpsc::Receiver;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::transport::Event;

/// One entry, accumulated from the four lifecycle events of a request.
struct Entry {
    /// The backend's monotonic timestamps, when it carried any: the
    /// entry's own duration, and a fallback pairing clock.
    started: Option<f64>,
    ended: Option<f64>,
    /// The epoch seconds `requestWillBeSent` carried, when it did.
    wall: Option<f64>,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    /// The response, once one arrived.
    response: Option<Reply>,
    /// Why the load failed, when it failed.
    error: Option<String>,
}

/// What `responseReceived` answered about one request.
struct Reply {
    status: u64,
    status_text: String,
    headers: Vec<(String, String)>,
    mime: String,
    encoded: i64,
}

/// The recorder a run arms when its document opts in.
pub(crate) struct HarWatch {
    sent: Receiver<Event>,
    received: Receiver<Event>,
    finished: Receiver<Event>,
    failed: Receiver<Event>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl HarWatch {
    pub(crate) fn new(
        sent: Receiver<Event>,
        received: Receiver<Event>,
        finished: Receiver<Event>,
        failed: Receiver<Event>,
    ) -> Self {
        Self {
            sent,
            received,
            finished,
            failed,
            entries: Vec::new(),
            index: BTreeMap::new(),
        }
    }

    /// Fold every buffered lifecycle event into the entries. The
    /// channels are unbounded, so nothing was lost by waiting; only the
    /// fallback clock coarsens, and a backend that names its own
    /// timestamps is preferred for every field it names.
    pub(crate) fn drain(&mut self) {
        while let Ok(event) = self.sent.try_recv() {
            self.request(&event);
        }
        while let Ok(event) = self.received.try_recv() {
            self.response(&event);
        }
        let mut ended = Vec::new();
        for inbox in [&self.finished, &self.failed] {
            while let Ok(event) = inbox.try_recv() {
                ended.push(event);
            }
        }
        for event in &ended {
            self.ended(event);
        }
    }

    fn request(&mut self, event: &Event) {
        let Some(id) = text(&event.params, "requestId") else {
            return;
        };
        if self.index.contains_key(&id) {
            return;
        }
        self.index.insert(id, self.entries.len());
        self.entries.push(Entry {
            started: number(&event.params, "timestamp"),
            ended: None,
            wall: number(&event.params, "wallTime"),
            method: event
                .params
                .pointer("/request/method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            url: event
                .params
                .pointer("/request/url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            headers: headers(event.params.pointer("/request/headers")),
            response: None,
            error: None,
        });
    }

    fn response(&mut self, event: &Event) {
        let Some(id) = text(&event.params, "requestId") else {
            return;
        };
        let Some(&at) = self.index.get(&id) else {
            return;
        };
        let Some(response) = event.params.get("response") else {
            return;
        };
        let read = |key: &str| {
            response
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        self.entries[at].response = Some(Reply {
            status: response
                .get("status")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            status_text: read("statusText"),
            headers: headers(Some(response)),
            mime: read("mimeType"),
            encoded: response
                .get("encodedDataLength")
                .and_then(Value::as_i64)
                .unwrap_or(-1),
        });
    }

    fn ended(&mut self, event: &Event) {
        let Some(id) = text(&event.params, "requestId") else {
            return;
        };
        let Some(&at) = self.index.get(&id) else {
            return;
        };
        self.entries[at].ended = number(&event.params, "timestamp");
        if self.entries[at].response.is_none() {
            self.entries[at].error = Some(
                event
                    .params
                    .get("errorText")
                    .and_then(Value::as_str)
                    .unwrap_or("loading failed")
                    .to_owned(),
            );
        }
    }

    /// The HAR 1.2 document: one entry per request the browser reported,
    /// in the order the events arrived.
    pub(crate) fn document(&mut self) -> String {
        self.drain();
        let now = SystemTime::now();
        let entries: Vec<Value> = self
            .entries
            .iter()
            .map(|entry| self.one(entry, now))
            .collect();
        let log = json!({
            "log": {
                "version": "1.2",
                "creator": { "name": "webprobe", "version": env!("CARGO_PKG_VERSION") },
                "entries": entries,
            }
        });
        serde_json::to_string(&log).unwrap_or_default()
    }

    fn one(&self, entry: &Entry, drained: SystemTime) -> Value {
        let started = entry
            .wall
            .map(rfc3339)
            .unwrap_or_else(|| rfc3339(epoch_of(drained)));
        let time = match (entry.started, entry.ended) {
            (Some(started), Some(ended)) => {
                (((ended - started) * 1000.0).max(0.0) * 1000.0).round() / 1000.0
            }
            _ => 0.0,
        };
        let request = json!({
            "method": entry.method,
            "url": entry.url,
            "httpVersion": "",
            "headers": named(&entry.headers),
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": -1,
        });
        let response = match &entry.response {
            Some(reply) => json!({
                "status": reply.status,
                "statusText": reply.status_text,
                "httpVersion": "",
                "headers": named(&reply.headers),
                "cookies": [],
                "content": { "size": reply.encoded, "mimeType": reply.mime },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
            }),
            None => json!({
                "status": 0,
                "statusText": entry.error.clone().unwrap_or_default(),
                "httpVersion": "",
                "headers": [],
                "cookies": [],
                "content": { "size": 0, "mimeType": "" },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
                "_error": entry.error.clone().unwrap_or_else(|| {
                    "no response observed before the run ended".to_owned()
                }),
            }),
        };
        json!({
            "startedDateTime": started,
            "time": time,
            "request": request,
            "response": response,
            "cache": {},
            "timings": { "send": -1.0, "wait": -1.0, "receive": -1.0 },
        })
    }
}

/// An object's headers as name-value pairs, in the object's own order.
fn headers(object: Option<&Value>) -> Vec<(String, String)> {
    object
        .and_then(Value::as_object)
        .map(|fields| {
            fields
                .iter()
                .map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

/// Name-value pairs as HAR header objects.
fn named(pairs: &[(String, String)]) -> Vec<Value> {
    pairs
        .iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

fn text(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|id| !id.is_empty())
}

fn number(params: &Value, key: &str) -> Option<f64> {
    params.get(key).and_then(Value::as_f64)
}

fn epoch_of(at: SystemTime) -> f64 {
    at.duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs_f64())
        .unwrap_or_default()
}

/// Epoch seconds as an RFC 3339 UTC timestamp, hand-formatted: days
/// from the civil date algorithm (Hinnant's), no calendar dependency.
fn rfc3339(seconds: f64) -> String {
    let whole = seconds.floor() as i64;
    let millis = ((seconds - seconds.floor()) * 1000.0).round() as i64;
    let days = whole.div_euclid(86_400);
    let rest = whole.rem_euclid(86_400);
    let (year, month, day) = civil(days);
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);
    let carry = millis / 1000;
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{:02}.{:03}Z",
        second + carry,
        millis % 1000
    )
}

/// The civil date of a day count since 1970-01-01 (Hinnant's algorithm).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}
