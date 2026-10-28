//! ULIDs and the `issued-ids` log. Every id the ledger hands out is
//! appended there under the fence, above every id issued before it; a
//! grant may claim a pre-minted id once. `Ulid::fresh` needs no ledger.

use std::fmt;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use serde_json::Value;

use crate::Error;
use crate::fence::Fence;
use crate::liveness::RecordKind;
use crate::location::{ISSUED_IDS, Ledger};
use crate::record::{self, Fields};

/// Crockford base32, the ULID text alphabet.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// A ULID's text length.
pub const ULID_LEN: usize = 26;
const RANDOM_BITS: u32 = 80;
const RANDOM_MASK: u128 = (1 << RANDOM_BITS) - 1;
const TIME_LIMIT: u64 = 1 << 48;

/// A 128-bit ULID: 48 bits of unix milliseconds, then 80 random bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ulid(u128);

impl Ulid {
    /// The id for a timestamp and 80 bits of entropy, or `None` when the
    /// timestamp does not fit in 48 bits.
    pub fn from_parts(unix_ms: u64, entropy: [u8; 10]) -> Option<Self> {
        if unix_ms >= TIME_LIMIT {
            return None;
        }
        let random = entropy
            .iter()
            .fold(0u128, |acc, byte| (acc << 8) | u128::from(*byte));
        Some(Self((u128::from(unix_ms) << RANDOM_BITS) | random))
    }

    /// A fresh id from kernel entropy and the wall clock, minted without
    /// a ledger: no fence, no file, nothing recorded. Ids minted here
    /// are never checked against `issued-ids`, so they suit run ids that
    /// no grant will claim; 80 random bits per millisecond keep them
    /// apart. An empty entropy pool or an unusable clock refuses.
    pub fn fresh() -> Result<Self, Error> {
        let entropy = entropy()?;
        let now = now_ms()?;
        Self::from_parts(now, entropy).ok_or_else(|| Error::Clock {
            why: format!("{now} ms does not fit a ULID timestamp"),
        })
    }

    /// The millisecond timestamp the id carries.
    pub fn unix_ms(self) -> u64 {
        (self.0 >> RANDOM_BITS) as u64
    }

    /// The raw 128-bit value.
    pub fn to_u128(self) -> u128 {
        self.0
    }

    /// The next id with the same timestamp, or `None` when the random
    /// part is exhausted: an id never borrows a millisecond it does not
    /// carry.
    fn successor(self) -> Option<Self> {
        (self.0 & RANDOM_MASK != RANDOM_MASK).then_some(Self(self.0 + 1))
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = String::with_capacity(ULID_LEN);
        for i in 0..ULID_LEN {
            let shift = 5 * (ULID_LEN - 1 - i);
            text.push(ALPHABET[((self.0 >> shift) & 0x1f) as usize] as char);
        }
        f.write_str(&text)
    }
}

impl FromStr for Ulid {
    type Err = String;

    /// Only the canonical form parses: 26 upper-case Crockford digits,
    /// the first at most `7`. Lower case and the Crockford aliases are
    /// refused, so one id has exactly one spelling.
    fn from_str(text: &str) -> Result<Self, String> {
        if text.len() != ULID_LEN {
            return Err(format!("{text:?} is not {ULID_LEN} characters"));
        }
        let mut value = 0u128;
        for (i, byte) in text.bytes().enumerate() {
            let digit = ALPHABET
                .iter()
                .position(|&a| a == byte)
                .ok_or_else(|| format!("{text:?} holds {:?}, not a ULID digit", byte as char))?;
            if i == 0 && digit > 7 {
                return Err(format!("{text:?} overflows 128 bits"));
            }
            value = (value << 5) | digit as u128;
        }
        Ok(Self(value))
    }
}

/// 80 bits from the kernel, never blocking: an entropy pool that is not
/// ready refuses rather than waits.
pub fn entropy() -> Result<[u8; 10], Error> {
    let mut buf = [0u8; 10];
    let mut filled = 0;
    while filled < buf.len() {
        // SAFETY: the pointer and length describe the unfilled tail of
        // `buf`.
        let rc = unsafe {
            libc::getrandom(
                buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - filled,
                libc::GRND_NONBLOCK,
            )
        };
        if rc > 0 {
            filled += rc as usize;
            continue;
        }
        let e = std::io::Error::last_os_error();
        if rc < 0 && e.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(Error::Entropy {
            why: if rc == 0 {
                "getrandom returned no bytes".to_string()
            } else {
                e.to_string()
            },
        });
    }
    Ok(buf)
}

/// The current unix time in milliseconds, refused when the clock reads
/// before the epoch or past what a ULID can carry.
pub fn now_ms() -> Result<u64, Error> {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| Error::Clock { why: e.to_string() })?
        .as_millis();
    u64::try_from(ms)
        .ok()
        .filter(|ms| *ms < TIME_LIMIT)
        .ok_or_else(|| Error::Clock {
            why: format!("{ms} ms does not fit a ULID timestamp"),
        })
}

impl Ledger {
    /// Mints a fresh id under the fence. Entropy and the clock are read
    /// before the fence is taken, so the fenced body is file I/O only.
    pub fn mint(&self) -> Result<Ulid, Error> {
        let entropy = entropy()?;
        let now = now_ms()?;
        self.fence("mint", |f| f.mint_at(now, entropy))
    }

    /// Claims a pre-minted id for a grant under the fence.
    pub fn claim(&self, id: Ulid) -> Result<(), Error> {
        let now = now_ms()?;
        self.fence("claim", |f| f.claim_at(id, now))
    }
}

/// What the `issued-ids` log holds.
#[derive(Debug, Default)]
pub struct Issued {
    /// Every issued id, in issue order, which is strictly ascending.
    pub issued: Vec<Ulid>,
    /// Every id a grant has claimed.
    pub claimed: Vec<Ulid>,
}

impl Issued {
    /// The greatest id issued so far.
    pub fn last(&self) -> Option<Ulid> {
        self.issued.last().copied()
    }
}

impl Fence<'_> {
    /// Mints the id for `now` and `entropy`, or the successor of the
    /// greatest id issued so far when that is not below it, and appends
    /// it to `issued-ids`. A log that already holds the id refuses with
    /// `id-reuse`; a log that does not validate whole is refused by name
    /// and never repaired.
    pub fn mint_at(&mut self, now: u64, entropy: [u8; 10]) -> Result<Ulid, Error> {
        let log = self.issued()?;
        let fresh = Ulid::from_parts(now, entropy).ok_or_else(|| Error::Clock {
            why: format!("{now} ms does not fit a ULID timestamp"),
        })?;
        let id = match log.last() {
            Some(last) if fresh <= last => last.successor().ok_or(Error::IdExhausted {
                last: last.to_string(),
            })?,
            _ => fresh,
        };
        if log.issued.contains(&id) {
            return Err(Error::IdReuse { id: id.to_string() });
        }
        self.append_issued("issue", id, now)?;
        Ok(id)
    }

    /// Claims a pre-minted id for a grant: it must have been issued, and
    /// neither an earlier claim nor a grant record may exist for it.
    pub fn claim_at(&mut self, id: Ulid, now: u64) -> Result<(), Error> {
        let log = self.issued()?;
        if !log.issued.contains(&id) {
            return Err(Error::IdNotIssued { id: id.to_string() });
        }
        let text = id.to_string();
        if log.claimed.contains(&id) || self.read_record(RecordKind::Grant, &text)?.is_some() {
            return Err(Error::IdReuse { id: text });
        }
        self.append_issued("claim", id, now)
    }

    /// Reads and validates the whole `issued-ids` log.
    pub fn issued(&self) -> Result<Issued, Error> {
        let path = self.ledger.root().join(ISSUED_IDS);
        let bytes = fs::read(&path).map_err(|why| Error::Io {
            path: path.clone(),
            why,
        })?;
        parse_log(&path, &bytes)
    }

    fn append_issued(&mut self, event: &str, id: Ulid, at_ms: u64) -> Result<(), Error> {
        let path = self.ledger.root().join(ISSUED_IDS);
        let line = record::render(&[
            ("event", Value::from(event)),
            ("id", Value::from(id.to_string())),
            ("at_ms", Value::from(at_ms)),
        ]);
        let mut file = fs::OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|why| Error::Io {
                path: path.clone(),
                why,
            })?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|why| Error::Io { path, why })
    }
}

/// Parses the log: one versioned object per newline-terminated line,
/// issue ids strictly ascending, each claim naming an issued, unclaimed
/// id. A last line without its newline is a cut-short append.
fn parse_log(path: &Path, bytes: &[u8]) -> Result<Issued, Error> {
    let mut log = Issued::default();
    let Some(body) = bytes.strip_suffix(b"\n") else {
        if bytes.is_empty() {
            return Ok(log);
        }
        return Err(Error::RecordTruncated {
            path: path.to_path_buf(),
        });
    };
    for (n, line) in body.split(|&b| b == b'\n').enumerate() {
        let (event, id) = log_line(path, line).map_err(|e| on_line(e, n + 1))?;
        let refuse = |why: String| Error::RecordInvalid {
            path: path.to_path_buf(),
            why: format!("line {}: {why}", n + 1),
        };
        match event.as_str() {
            "issue" if log.issued.contains(&id) => {
                return Err(Error::IdReuse { id: id.to_string() });
            }
            "issue" if log.last().is_some_and(|last| id < last) => {
                return Err(refuse(format!("{id} was issued below an earlier id")));
            }
            "issue" => log.issued.push(id),
            "claim" if !log.issued.contains(&id) => {
                return Err(refuse(format!("{id} was claimed but never issued")));
            }
            "claim" if log.claimed.contains(&id) => {
                return Err(Error::IdReuse { id: id.to_string() });
            }
            "claim" => log.claimed.push(id),
            other => return Err(refuse(format!("unknown event {other:?}"))),
        }
    }
    Ok(log)
}

fn log_line(path: &Path, line: &[u8]) -> Result<(String, Ulid), Error> {
    let mut fields = Fields::new(path, record::object(path, line)?);
    let event = fields.string("event")?;
    let id = fields.ulid("id")?;
    fields.uint("at_ms")?;
    fields.done()?;
    Ok((event, id))
}

/// Names the log line a record refusal came from.
fn on_line(e: Error, line: usize) -> Error {
    match e {
        Error::RecordInvalid { path, why } => Error::RecordInvalid {
            path,
            why: format!("line {line}: {why}"),
        },
        other => other,
    }
}
