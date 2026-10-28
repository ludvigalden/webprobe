//! The versioned ledger records. Each is one JSON line: `schemaVersion`
//! 1 first, then every declared field in order, `null` only where
//! nullable, quantities as integers. Anything else is refused by name
//! and never repaired.

use std::path::Path;

use serde_json::{Map, Value};

use crate::Error;
use crate::fence::Fence;
use crate::id::Ulid;
use crate::liveness::RecordKind;

/// The one schema version every ledger record carries.
pub const SCHEMA_VERSION: u64 = 1;

/// The single extension a grant's deadline may receive.
pub const EXTENSION_MS: u64 = 600_000;

const VERSION_KEY: &str = "schemaVersion";

/// The browser class a record reserves for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// lightpanda: DOM and JS, no layout or paint.
    Light,
    /// A rendering chromium.
    Full,
}

impl Class {
    /// The spelling records carry.
    pub fn spelling(self) -> &'static str {
        match self {
            Class::Light => "light",
            Class::Full => "full",
        }
    }

    fn from_spelling(word: &str) -> Option<Self> {
        match word {
            "light" => Some(Class::Light),
            "full" => Some(Class::Full),
            _ => None,
        }
    }
}

/// A live grant: who holds it, what it reserves, and its deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    /// The grant id, which is also the run id.
    pub id: Ulid,
    pub class: Class,
    pub reservation_mem_mib: u64,
    /// Reserved CPU in thousandths of a core.
    pub reservation_millicores: u64,
    /// `None` until the grant has been observed.
    pub observed_mem_peak_mib: Option<u64>,
    /// `None` until the grant has been observed.
    pub observed_cpu_millicores_smoothed: Option<u64>,
    /// Where the observed values came from; `None` exactly when
    /// neither has been observed.
    pub observed_source: Option<String>,
    pub pid: u32,
    pub uid: u32,
    pub label: String,
    pub purpose: String,
    pub max_duration_ms: u64,
    /// `created_at_ms + max_duration_ms`, plus [`EXTENSION_MS`] when
    /// `extended`.
    pub deadline_ms: u64,
    /// Whether the single extension has been spent.
    pub extended: bool,
    pub session: bool,
    /// The grant's cgroup scope; `None` where no scope exists.
    pub cgroup_path: Option<String>,
    /// The run directory.
    pub artifact_root: String,
    pub created_at_ms: u64,
}

/// A waiting request in the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketRecord {
    /// The ticket number from the ledger's ticket counter.
    pub id: u64,
    pub label: String,
    pub purpose: String,
    pub class: Class,
    pub reservation_mem_mib: u64,
    pub reservation_millicores: u64,
    pub max_duration_ms: u64,
    pub wait_timeout_ms: u64,
    pub created_at_ms: u64,
}

/// The learned peaks of one document under one class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnRecord {
    /// Lower-case hex sha256 of the persisted input.
    pub input_sha256: String,
    pub class: Class,
    /// Completed runs folded into the estimate.
    pub runs: u64,
    pub mem_peak_mib: u64,
    pub cpu_millicores: u64,
    pub updated_at_ms: u64,
}

impl GrantRecord {
    /// Parses and validates one grant record file.
    pub fn parse(path: &Path, bytes: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(path, document(path, bytes)?);
        let record = Self {
            id: f.ulid("id")?,
            class: f.class("class")?,
            reservation_mem_mib: f.positive("reservation_mem_mib")?,
            reservation_millicores: f.positive("reservation_millicores")?,
            observed_mem_peak_mib: f.opt_uint("observed_mem_peak_mib")?,
            observed_cpu_millicores_smoothed: f.opt_uint("observed_cpu_millicores_smoothed")?,
            observed_source: f.opt_text("observed_source")?,
            pid: f.uint32("pid")?,
            uid: f.uint32("uid")?,
            label: f.text("label")?,
            purpose: f.any_text("purpose")?,
            max_duration_ms: f.positive("max_duration_ms")?,
            deadline_ms: f.uint("deadline_ms")?,
            extended: f.boolean("extended")?,
            session: f.boolean("session")?,
            cgroup_path: f.opt_absolute("cgroup_path")?,
            artifact_root: f.absolute("artifact_root")?,
            created_at_ms: f.uint("created_at_ms")?,
        };
        f.done()?;
        record.check().map_err(|why| invalid(path, why))?;
        Ok(record)
    }

    /// The record's bytes: one line, fields in declared order.
    pub fn to_bytes(&self) -> Vec<u8> {
        render(&[
            ("id", Value::from(self.id.to_string())),
            ("class", Value::from(self.class.spelling())),
            ("reservation_mem_mib", Value::from(self.reservation_mem_mib)),
            (
                "reservation_millicores",
                Value::from(self.reservation_millicores),
            ),
            (
                "observed_mem_peak_mib",
                Value::from(self.observed_mem_peak_mib),
            ),
            (
                "observed_cpu_millicores_smoothed",
                Value::from(self.observed_cpu_millicores_smoothed),
            ),
            ("observed_source", Value::from(self.observed_source.clone())),
            ("pid", Value::from(self.pid)),
            ("uid", Value::from(self.uid)),
            ("label", Value::from(self.label.clone())),
            ("purpose", Value::from(self.purpose.clone())),
            ("max_duration_ms", Value::from(self.max_duration_ms)),
            ("deadline_ms", Value::from(self.deadline_ms)),
            ("extended", Value::from(self.extended)),
            ("session", Value::from(self.session)),
            ("cgroup_path", Value::from(self.cgroup_path.clone())),
            ("artifact_root", Value::from(self.artifact_root.clone())),
            ("created_at_ms", Value::from(self.created_at_ms)),
        ])
        .into_bytes()
    }

    /// The cross-field rules a parsed record must also meet.
    fn check(&self) -> Result<(), String> {
        if self.pid == 0 {
            return Err("pid 0 names no process".to_string());
        }
        let observed =
            self.observed_mem_peak_mib.is_some() || self.observed_cpu_millicores_smoothed.is_some();
        if observed != self.observed_source.is_some() {
            return Err("observed_source must be set exactly when a value is observed".to_string());
        }
        let extension = if self.extended { EXTENSION_MS } else { 0 };
        let deadline = self
            .created_at_ms
            .checked_add(self.max_duration_ms)
            .and_then(|d| d.checked_add(extension));
        if deadline != Some(self.deadline_ms) {
            return Err(format!(
                "deadline_ms {} is not created_at_ms + max_duration_ms{}",
                self.deadline_ms,
                if self.extended {
                    " + one extension"
                } else {
                    ""
                }
            ));
        }
        Ok(())
    }
}

impl TicketRecord {
    /// Parses and validates one ticket record file.
    pub fn parse(path: &Path, bytes: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(path, document(path, bytes)?);
        let record = Self {
            id: f.positive("id")?,
            label: f.text("label")?,
            purpose: f.any_text("purpose")?,
            class: f.class("class")?,
            reservation_mem_mib: f.positive("reservation_mem_mib")?,
            reservation_millicores: f.positive("reservation_millicores")?,
            max_duration_ms: f.positive("max_duration_ms")?,
            wait_timeout_ms: f.uint("wait_timeout_ms")?,
            created_at_ms: f.uint("created_at_ms")?,
        };
        f.done()?;
        Ok(record)
    }

    /// The record's bytes: one line, fields in declared order.
    pub fn to_bytes(&self) -> Vec<u8> {
        render(&[
            ("id", Value::from(self.id)),
            ("label", Value::from(self.label.clone())),
            ("purpose", Value::from(self.purpose.clone())),
            ("class", Value::from(self.class.spelling())),
            ("reservation_mem_mib", Value::from(self.reservation_mem_mib)),
            (
                "reservation_millicores",
                Value::from(self.reservation_millicores),
            ),
            ("max_duration_ms", Value::from(self.max_duration_ms)),
            ("wait_timeout_ms", Value::from(self.wait_timeout_ms)),
            ("created_at_ms", Value::from(self.created_at_ms)),
        ])
        .into_bytes()
    }
}

impl LearnRecord {
    /// Parses and validates one learned-peaks record file.
    pub fn parse(path: &Path, bytes: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(path, document(path, bytes)?);
        let record = Self {
            input_sha256: f.sha256("input_sha256")?,
            class: f.class("class")?,
            runs: f.positive("runs")?,
            mem_peak_mib: f.positive("mem_peak_mib")?,
            cpu_millicores: f.positive("cpu_millicores")?,
            updated_at_ms: f.uint("updated_at_ms")?,
        };
        f.done()?;
        Ok(record)
    }

    /// The record's bytes: one line, fields in declared order.
    pub fn to_bytes(&self) -> Vec<u8> {
        render(&[
            ("input_sha256", Value::from(self.input_sha256.clone())),
            ("class", Value::from(self.class.spelling())),
            ("runs", Value::from(self.runs)),
            ("mem_peak_mib", Value::from(self.mem_peak_mib)),
            ("cpu_millicores", Value::from(self.cpu_millicores)),
            ("updated_at_ms", Value::from(self.updated_at_ms)),
        ])
        .into_bytes()
    }
}

impl Fence<'_> {
    /// Reads a grant record, refusing one that does not validate or
    /// that names another id. The file is left exactly as found.
    pub fn load_grant(&self, id: Ulid) -> Result<Option<GrantRecord>, Error> {
        let text = id.to_string();
        let Some(bytes) = self.read_record(RecordKind::Grant, &text)? else {
            return Ok(None);
        };
        let path = self.ledger.record_path(RecordKind::Grant, &text)?;
        let record = GrantRecord::parse(&path, &bytes)?;
        if record.id != id {
            return Err(invalid(&path, format!("the record names id {}", record.id)));
        }
        Ok(Some(record))
    }

    /// Writes a grant record after validating it, so an invalid record
    /// never reaches the ledger.
    pub fn store_grant(&mut self, record: &GrantRecord) -> Result<(), Error> {
        let text = record.id.to_string();
        let path = self.ledger.record_path(RecordKind::Grant, &text)?;
        record.check().map_err(|why| invalid(&path, why))?;
        self.write_record(RecordKind::Grant, &text, &record.to_bytes())
    }

    /// Reads a ticket record, refusing one that does not validate or
    /// that names another id. The file is left exactly as found.
    pub fn load_ticket(&self, id: u64) -> Result<Option<TicketRecord>, Error> {
        let text = id.to_string();
        let Some(bytes) = self.read_record(RecordKind::Ticket, &text)? else {
            return Ok(None);
        };
        let path = self.ledger.record_path(RecordKind::Ticket, &text)?;
        let record = TicketRecord::parse(&path, &bytes)?;
        if record.id != id {
            return Err(invalid(&path, format!("the record names id {}", record.id)));
        }
        Ok(Some(record))
    }

    /// Writes a ticket record.
    pub fn store_ticket(&mut self, record: &TicketRecord) -> Result<(), Error> {
        self.write_record(
            RecordKind::Ticket,
            &record.id.to_string(),
            &record.to_bytes(),
        )
    }
}

fn invalid(path: &Path, why: String) -> Error {
    Error::RecordInvalid {
        path: path.to_path_buf(),
        why,
    }
}

/// One record line: `schemaVersion` first, then `fields` in order.
pub(crate) fn render(fields: &[(&str, Value)]) -> String {
    let mut line = format!("{{\"{VERSION_KEY}\":{SCHEMA_VERSION}");
    for (key, value) in fields {
        line.push(',');
        line.push_str(&Value::from(*key).to_string());
        line.push(':');
        line.push_str(&value.to_string());
    }
    line.push_str("}\n");
    line
}

/// A whole record file: one object and its terminating newline. An
/// empty file or one cut short is truncated, never padded out.
fn document(path: &Path, bytes: &[u8]) -> Result<Map<String, Value>, Error> {
    match bytes.split_last() {
        Some((b'\n', body)) => object(path, body),
        _ => Err(Error::RecordTruncated {
            path: path.to_path_buf(),
        }),
    }
}

/// One versioned object, its version checked and removed. Duplicate
/// keys are refused: a JSON reader would silently keep the last.
pub(crate) fn object(path: &Path, bytes: &[u8]) -> Result<Map<String, Value>, Error> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(invalid(path, "an empty line holds no record".to_string()));
    }
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(e) if e.is_eof() => {
            return Err(Error::RecordTruncated {
                path: path.to_path_buf(),
            });
        }
        Err(e) => return Err(invalid(path, format!("not JSON: {e}"))),
    };
    let Value::Object(mut map) = value else {
        return Err(invalid(path, "not a JSON object".to_string()));
    };
    if top_level_members(bytes) != map.len() {
        return Err(invalid(path, "a key appears more than once".to_string()));
    }
    match map.remove(VERSION_KEY) {
        None => Err(invalid(path, format!("{VERSION_KEY} is missing"))),
        Some(v) if v.as_u64() == Some(SCHEMA_VERSION) => Ok(map),
        Some(v) if v.is_number() => Err(Error::RecordVersion {
            path: path.to_path_buf(),
            found: v.to_string(),
        }),
        Some(v) => Err(invalid(path, format!("{VERSION_KEY} is {v}, not a number"))),
    }
}

/// The member count of a top-level object already known to be valid
/// JSON: the colons at depth one, outside strings.
fn top_level_members(bytes: &[u8]) -> usize {
    let (mut depth, mut members) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for &b in bytes {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            b':' if depth == 1 => members += 1,
            _ => {}
        }
    }
    members
}

/// Takes typed fields out of a record object, one each, and refuses
/// whatever is missing, mistyped or left over.
pub(crate) struct Fields<'p> {
    path: &'p Path,
    map: Map<String, Value>,
}

impl<'p> Fields<'p> {
    pub(crate) fn new(path: &'p Path, map: Map<String, Value>) -> Self {
        Self { path, map }
    }

    fn take(&mut self, key: &str) -> Result<Value, Error> {
        self.map
            .remove(key)
            .ok_or_else(|| invalid(self.path, format!("{key} is missing")))
    }

    fn wrong(&self, key: &str, want: &str, got: &Value) -> Error {
        invalid(self.path, format!("{key} is {got}, not {want}"))
    }

    pub(crate) fn uint(&mut self, key: &str) -> Result<u64, Error> {
        let v = self.take(key)?;
        v.as_u64()
            .ok_or_else(|| self.wrong(key, "a non-negative integer", &v))
    }

    pub(crate) fn positive(&mut self, key: &str) -> Result<u64, Error> {
        let v = self.take(key)?;
        v.as_u64()
            .filter(|n| *n > 0)
            .ok_or_else(|| self.wrong(key, "a positive integer", &v))
    }

    fn uint32(&mut self, key: &str) -> Result<u32, Error> {
        let v = self.take(key)?;
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| self.wrong(key, "a 32-bit unsigned integer", &v))
    }

    pub(crate) fn opt_uint(&mut self, key: &str) -> Result<Option<u64>, Error> {
        let v = self.take(key)?;
        if v.is_null() {
            return Ok(None);
        }
        v.as_u64()
            .map(Some)
            .ok_or_else(|| self.wrong(key, "null or a non-negative integer", &v))
    }

    fn boolean(&mut self, key: &str) -> Result<bool, Error> {
        let v = self.take(key)?;
        v.as_bool().ok_or_else(|| self.wrong(key, "a boolean", &v))
    }

    pub(crate) fn string(&mut self, key: &str) -> Result<String, Error> {
        let v = self.take(key)?;
        match v {
            Value::String(s) => Ok(s),
            other => Err(self.wrong(key, "a string", &other)),
        }
    }

    /// Text shown to waiters: control characters could rewrite their
    /// terminal, so they are refused.
    fn any_text(&mut self, key: &str) -> Result<String, Error> {
        let s = self.string(key)?;
        if s.chars().any(char::is_control) {
            return Err(invalid(
                self.path,
                format!("{key} holds a control character"),
            ));
        }
        Ok(s)
    }

    fn text(&mut self, key: &str) -> Result<String, Error> {
        let s = self.any_text(key)?;
        if s.is_empty() {
            return Err(invalid(self.path, format!("{key} is empty")));
        }
        Ok(s)
    }

    pub(crate) fn opt_text(&mut self, key: &str) -> Result<Option<String>, Error> {
        if self.map.get(key).is_some_and(Value::is_null) {
            self.map.remove(key);
            return Ok(None);
        }
        self.text(key).map(Some)
    }

    fn absolute(&mut self, key: &str) -> Result<String, Error> {
        let s = self.text(key)?;
        if !s.starts_with('/') {
            return Err(invalid(
                self.path,
                format!("{key} {s:?} is not an absolute path"),
            ));
        }
        Ok(s)
    }

    fn opt_absolute(&mut self, key: &str) -> Result<Option<String>, Error> {
        if self.map.get(key).is_some_and(Value::is_null) {
            self.map.remove(key);
            return Ok(None);
        }
        self.absolute(key).map(Some)
    }

    pub(crate) fn ulid(&mut self, key: &str) -> Result<Ulid, Error> {
        let s = self.string(key)?;
        s.parse::<Ulid>()
            .map_err(|why| invalid(self.path, format!("{key}: {why}")))
    }

    fn class(&mut self, key: &str) -> Result<Class, Error> {
        let s = self.string(key)?;
        Class::from_spelling(&s)
            .ok_or_else(|| invalid(self.path, format!("{key} {s:?} is not light or full")))
    }

    fn sha256(&mut self, key: &str) -> Result<String, Error> {
        let s = self.string(key)?;
        let hex = s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex {
            return Err(invalid(
                self.path,
                format!("{key} is not 64 lower-case hex digits"),
            ));
        }
        Ok(s)
    }

    /// Refuses any field the record type does not declare.
    pub(crate) fn done(self) -> Result<(), Error> {
        if self.map.is_empty() {
            return Ok(());
        }
        let unknown: Vec<&str> = self.map.keys().map(String::as_str).collect();
        Err(invalid(
            self.path,
            format!("unknown field(s): {}", unknown.join(", ")),
        ))
    }
}
