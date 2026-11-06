//! Learned per-document peaks under `learn/`, keyed by input sha256
//! and class. A file that cannot be read or does not validate is
//! ignored and reported, never read as zero, and never overwritten.

use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::fence::Fence;
use crate::location::{LEARN, Layout, Ledger};
use crate::record::{Class, LearnRecord};

/// Larger than any learn record; a bigger file is ignored unread.
const LEARN_CAP: u64 = 4096;

/// Which document and class a learned record describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnKey {
    input_sha256: String,
    class: Class,
}

impl LearnKey {
    /// `input_sha256` must be 64 lower-case hex digits, the form the
    /// run record carries; `None` otherwise.
    pub fn new(input_sha256: &str, class: Class) -> Option<Self> {
        let hex = input_sha256.len() == 64
            && input_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        hex.then(|| Self {
            input_sha256: input_sha256.to_string(),
            class,
        })
    }

    pub fn input_sha256(&self) -> &str {
        &self.input_sha256
    }

    pub fn class(&self) -> Class {
        self.class
    }

    fn stem(&self) -> String {
        format!("{}-{}", self.input_sha256, self.class.spelling())
    }
}

/// One completed run's observed peaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    mem_peak_mib: u64,
    cpu_millicores: u64,
}

impl Sample {
    /// Callers round finer units up, so a real observation is never
    /// zero; `None` when either value is.
    pub fn new(mem_peak_mib: u64, cpu_millicores: u64) -> Option<Self> {
        (mem_peak_mib > 0 && cpu_millicores > 0).then_some(Self {
            mem_peak_mib,
            cpu_millicores,
        })
    }

    pub fn mem_peak_mib(&self) -> u64 {
        self.mem_peak_mib
    }

    pub fn cpu_millicores(&self) -> u64 {
        self.cpu_millicores
    }
}

/// What reading a learned record found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Learned {
    /// No record exists for the key.
    Absent,
    /// A valid record for exactly this key.
    Found(LearnRecord),
    /// A record exists but was not used; reported, never blocking.
    Ignored(Ignored),
}

/// Why a learned record was not used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ignored {
    pub path: PathBuf,
    /// The refusal spelling, e.g. `ledger-record-invalid`.
    pub code: &'static str,
    pub why: String,
}

impl std::fmt::Display for Ignored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "learned peaks ignored: {}", self.why)
    }
}

/// What folding a sample at release did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Folded {
    /// The record now holds the sample.
    Stored(LearnRecord),
    /// The existing file was left exactly as found and the sample was
    /// not recorded.
    Kept(Ignored),
}

impl Ledger {
    /// The learned-peaks file of `key`. Flat roots carry the uid, like
    /// every flat record, so a user only ever writes its own.
    pub fn learn_path(&self, key: &LearnKey) -> PathBuf {
        match self.layout() {
            Layout::Nested => self.root().join(LEARN).join(format!("{}.json", key.stem())),
            Layout::Flat => self
                .root()
                .join(format!("learn-{}-{}.json", self.uid(), key.stem())),
        }
    }
}

impl Ledger {
    /// Folds a completed run's peaks into the learned record at
    /// release, in its own fenced round.
    pub fn learn_at_release(
        &self,
        key: &LearnKey,
        sample: Sample,
        now_ms: u64,
    ) -> Result<Folded, Error> {
        self.fence("learn", |f| f.store_learn_sample(key, sample, now_ms))
    }
}

impl Fence<'_> {
    /// Reads the learned record of `key`. Every failure is folded into
    /// [`Learned::Ignored`]; this never refuses.
    pub fn load_learn(&self, key: &LearnKey) -> Learned {
        let path = self.ledger.learn_path(key);
        let bytes = match learn_bytes(&path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Learned::Absent,
            Err(e) => return Learned::Ignored(ignored(&path, &e)),
        };
        match LearnRecord::parse(&path, &bytes) {
            Ok(r) if r.input_sha256 == key.input_sha256 && r.class == key.class => {
                Learned::Found(r)
            }
            Ok(r) => {
                let e = Error::RecordInvalid {
                    path: path.clone(),
                    why: format!(
                        "the record describes {} {}, not this key",
                        r.input_sha256,
                        r.class.spelling()
                    ),
                };
                Learned::Ignored(ignored(&path, &e))
            }
            Err(e) => Learned::Ignored(ignored(&path, &e)),
        }
    }

    /// Folds one completed run into the record of `key` at `now_ms`:
    /// EWMA with α 0.5, rounded up. An existing file that is not a
    /// valid record of this key is kept as found.
    pub fn store_learn_sample(
        &mut self,
        key: &LearnKey,
        sample: Sample,
        now_ms: u64,
    ) -> Result<Folded, Error> {
        let record = match self.load_learn(key) {
            Learned::Ignored(why) => return Ok(Folded::Kept(why)),
            Learned::Absent => LearnRecord {
                input_sha256: key.input_sha256.clone(),
                class: key.class,
                runs: 1,
                mem_peak_mib: sample.mem_peak_mib,
                cpu_millicores: sample.cpu_millicores,
                updated_at_ms: now_ms,
            },
            Learned::Found(prev) => LearnRecord {
                runs: prev.runs.saturating_add(1),
                mem_peak_mib: half_up(prev.mem_peak_mib, sample.mem_peak_mib),
                cpu_millicores: half_up(prev.cpu_millicores, sample.cpu_millicores),
                updated_at_ms: now_ms,
                ..prev
            },
        };
        let path = self.ledger.learn_path(key);
        self.write_record_at(&path, &record.to_bytes())?;
        Ok(Folded::Stored(record))
    }
}

/// The α 0.5 EWMA step, rounded up so an estimate never understates.
fn half_up(prev: u64, sample: u64) -> u64 {
    let sum = u128::from(prev) + u128::from(sample);
    u64::try_from(sum.div_ceil(2)).unwrap_or(u64::MAX)
}

pub(crate) fn ignored(path: &Path, e: &Error) -> Ignored {
    Ignored {
        path: path.to_path_buf(),
        code: e.code(),
        why: e.to_string(),
    }
}

/// The file's bytes, `None` when absent. A symlink, a non-file or an
/// oversized file is an error, never followed or buffered.
pub(crate) fn learn_bytes(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    let io = |why: std::io::Error| Error::Io {
        path: path.to_path_buf(),
        why,
    };
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    if !file.metadata().map_err(io)?.is_file() {
        return Err(Error::RecordInvalid {
            path: path.to_path_buf(),
            why: "not a regular file".to_string(),
        });
    }
    let mut bytes = Vec::new();
    file.take(LEARN_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > LEARN_CAP {
        return Err(Error::RecordInvalid {
            path: path.to_path_buf(),
            why: format!("larger than {LEARN_CAP} bytes"),
        });
    }
    Ok(Some(bytes))
}
