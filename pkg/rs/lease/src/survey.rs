//! The read-only survey: what `status`, `probe` and doctor's lease
//! reconciliation see. Nothing here takes the fence, writes, creates,
//! reaps or deletes; a record is read as it stands and named in the
//! errors when it does not validate.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::learn::{Ignored, learn_bytes};
use crate::liveness::{Probed, RecordKind, probe_lock_at};
use crate::location::{LEARN, Layout, Ledger};
use crate::probe::{ProcRoots, digits, read_capped, unreadable};
use crate::record::{GrantRecord, LearnRecord, TicketRecord};

/// One grant as the survey found it, with its holder's liveness.
#[derive(Debug)]
pub struct GrantView {
    pub record: GrantRecord,
    pub liveness: Probed,
}

/// One waiting ticket as the survey found it.
#[derive(Debug)]
pub struct TicketView {
    pub record: TicketRecord,
    pub liveness: Probed,
}

/// One learn file as the survey found it.
#[derive(Debug)]
pub struct LearnView {
    pub path: PathBuf,
    pub state: LearnState,
}

/// Whether a learn file holds a usable record.
#[derive(Debug)]
pub enum LearnState {
    /// A valid record whose file names the same key.
    Valid(LearnRecord),
    /// Present but never used; reported, never blocking, never rewritten.
    Ignored(Ignored),
}

/// Everything one read-only walk found. An entry that could not be
/// listed, read or parsed is omitted from its list and named in
/// `errors`.
#[derive(Debug)]
pub struct Survey {
    /// Every readable grant record, in file-name order.
    pub grants: Vec<GrantView>,
    /// Every readable ticket record, in file-name order.
    pub tickets: Vec<TicketView>,
    /// Every learn file, valid or ignored, in file-name order.
    pub learn: Vec<LearnView>,
    /// What could not be listed, read or parsed, by name.
    pub errors: Vec<Error>,
}

impl Ledger {
    /// Walks the grants, tickets and learn files read-only. No fence is
    /// taken: the answer is a snapshot of the files as they stand, and a
    /// concurrent peer's mutation is never blocked or observed half-way
    /// through a record.
    pub fn survey(&self) -> Survey {
        let mut survey = Survey {
            grants: Vec::new(),
            tickets: Vec::new(),
            learn: Vec::new(),
            errors: Vec::new(),
        };
        self.survey_kind(RecordKind::Grant, &mut survey);
        self.survey_kind(RecordKind::Ticket, &mut survey);
        self.survey_learn(&mut survey);
        survey
    }

    /// The records of one kind: every readable record with its holder's
    /// liveness, and an error per entry that is not what the layout
    /// puts there.
    fn survey_kind(&self, kind: RecordKind, survey: &mut Survey) {
        let root = self.root().to_path_buf();
        let (dir, prefix) = match self.layout() {
            Layout::Nested => (root.join(kind.dir()), String::new()),
            Layout::Flat => (root.clone(), format!("{}-", kind.flat())),
        };
        let mut names = Vec::new();
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(why) => {
                            survey.errors.push(Error::Io {
                                path: dir.clone(),
                                why,
                            });
                            return;
                        }
                    };
                    let name = entry.file_name();
                    let Some(name) = name.to_str() else {
                        survey.errors.push(stray(&entry.path(), "a non-UTF-8 name"));
                        continue;
                    };
                    if !name.starts_with(&prefix) {
                        continue;
                    }
                    if name.ends_with(".json") {
                        names.push(name.to_owned());
                    } else if !name.ends_with(".lock") && !name.ends_with(".revoked") {
                        survey.errors.push(stray(
                            &entry.path(),
                            "not a record, lock or revocation marker",
                        ));
                    }
                }
            }
            // A root nothing has been granted in yet holds no directory.
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => {}
            Err(why) => {
                survey.errors.push(Error::Io {
                    path: dir.clone(),
                    why,
                });
                return;
            }
        }
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let stem = name.strip_suffix(".json").unwrap_or(&name);
            let id = match file_id(&path, stem, &prefix) {
                Ok(id) => id,
                Err(e) => {
                    survey.errors.push(e);
                    continue;
                }
            };
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(why) => {
                    survey.errors.push(Error::Io {
                        path: path.clone(),
                        why,
                    });
                    continue;
                }
            };
            let liveness = match self.lock_path(kind, &id) {
                Ok(lock) => probe_lock_at(&lock),
                Err(e) => Probed::Unknown { why: e.to_string() },
            };
            match kind {
                RecordKind::Grant => {
                    let record = match GrantRecord::parse(&path, &bytes) {
                        Ok(record) => record,
                        Err(e) => {
                            survey.errors.push(e);
                            continue;
                        }
                    };
                    if record.id.to_string() != id {
                        survey.errors.push(Error::RecordInvalid {
                            path: path.clone(),
                            why: format!("the record names id {}", record.id),
                        });
                        continue;
                    }
                    survey.grants.push(GrantView { record, liveness });
                }
                RecordKind::Ticket => {
                    let record = match TicketRecord::parse(&path, &bytes) {
                        Ok(record) => record,
                        Err(e) => {
                            survey.errors.push(e);
                            continue;
                        }
                    };
                    if record.id.to_string() != id {
                        survey.errors.push(Error::RecordInvalid {
                            path: path.clone(),
                            why: format!("the record names ticket {}", record.id),
                        });
                        continue;
                    }
                    survey.tickets.push(TicketView { record, liveness });
                }
            }
        }
    }

    /// Every learn file. A file that cannot be read or does not
    /// validate is an ignored state, exactly as a run would treat it —
    /// never an error and never rewritten.
    fn survey_learn(&self, survey: &mut Survey) {
        let root = self.root().to_path_buf();
        let (dir, prefix) = match self.layout() {
            Layout::Nested => (root.join(LEARN), String::new()),
            Layout::Flat => (root.clone(), "learn-".to_owned()),
        };
        let mut names = Vec::new();
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(why) => {
                            survey.errors.push(Error::Io {
                                path: dir.clone(),
                                why,
                            });
                            return;
                        }
                    };
                    let name = entry.file_name();
                    let Some(name) = name.to_str() else {
                        survey.errors.push(stray(&entry.path(), "a non-UTF-8 name"));
                        continue;
                    };
                    if !name.starts_with(&prefix) {
                        continue;
                    }
                    if name.ends_with(".json") {
                        names.push(name.to_owned());
                    } else {
                        survey
                            .errors
                            .push(stray(&entry.path(), "not a learn record"));
                    }
                }
            }
            // A root nothing has been granted in yet holds no directory.
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => {}
            Err(why) => {
                survey.errors.push(Error::Io {
                    path: dir.clone(),
                    why,
                });
                return;
            }
        }
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let stem = name.strip_suffix(".json").unwrap_or(&name);
            // A flat name carries the owner's uid before the key.
            let stripped = stem.strip_prefix(&prefix).unwrap_or(stem);
            let stem = if prefix.is_empty() {
                stripped.to_owned()
            } else {
                stripped
                    .split_once('-')
                    .map_or_else(String::new, |(_, key)| key.to_owned())
            };
            let state = match learn_bytes(&path) {
                Err(e) => LearnState::Ignored(ignored_of(&path, &e)),
                Ok(None) => LearnState::Ignored(Ignored {
                    path: path.clone(),
                    code: "ledger-io",
                    why: "the file vanished while it was read".to_string(),
                }),
                Ok(Some(bytes)) => match LearnRecord::parse(&path, &bytes) {
                    Err(e) => LearnState::Ignored(ignored_of(&path, &e)),
                    Ok(record) => {
                        if format!("{}-{}", record.input_sha256, record.class.spelling()) != stem {
                            LearnState::Ignored(Ignored {
                                path: path.clone(),
                                code: "ledger-record-invalid",
                                why: format!(
                                    "the record describes {} {}, not the key its file names",
                                    record.input_sha256,
                                    record.class.spelling()
                                ),
                            })
                        } else {
                            LearnState::Valid(record)
                        }
                    }
                },
            };
            survey.learn.push(LearnView { path, state });
        }
    }
}

/// The processes inside the grant scope `rel` names, or `None` when the
/// scope is already gone. Read-only: the scope is only read, never
/// created, emptied or removed.
pub fn scope_pids(roots: &ProcRoots, rel: &str) -> Result<Option<Vec<i32>>, Error> {
    let Some(below) = rel.strip_prefix('/') else {
        return Err(Error::RequestInvalid {
            why: format!("{rel:?} is not an absolute cgroup path"),
        });
    };
    let mut dir = roots.cgroup.clone();
    if !below.is_empty() {
        for part in below.split('/') {
            // Only plain names: `..` or an empty segment could walk the
            // read outside the cgroup tree.
            let plain = matches!(
                Path::new(part).components().collect::<Vec<_>>()[..],
                [std::path::Component::Normal(_)]
            );
            if !plain || part.contains(['\\', '\0']) {
                return Err(Error::RequestInvalid {
                    why: format!("{rel:?} has a non-plain component"),
                });
            }
            dir.push(part);
        }
    }
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(unreadable(&dir, "the scope is not a cgroup directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(why) => return Err(Error::Io { path: dir, why }),
    }
    let path = dir.join("cgroup.procs");
    let text = read_capped(&path)?;
    let mut pids = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let pid = digits(&path, line.trim())?;
        pids.push(i32::try_from(pid).map_err(|_| unreadable(&path, format!("pid {pid}")))?);
    }
    Ok(Some(pids))
}

/// The record id a file stem names; a flat stem also carries the
/// owner's uid, which only has to be well formed.
fn file_id(path: &Path, stem: &str, prefix: &str) -> Result<String, Error> {
    let stripped = stem.strip_prefix(prefix).unwrap_or(stem);
    let id = if prefix.is_empty() {
        stripped
    } else {
        let (uid, id) = stripped
            .split_once('-')
            .ok_or_else(|| stray(path, "no uid in a flat record name"))?;
        let uid_ok = !uid.is_empty()
            && uid.bytes().all(|b| b.is_ascii_digit())
            && uid.parse::<u32>().is_ok();
        if !uid_ok {
            return Err(stray(path, "a malformed uid"));
        }
        id
    };
    if id.is_empty() || id.starts_with('.') {
        return Err(stray(path, "the name holds no record id"));
    }
    Ok(id.to_owned())
}

fn stray(path: &Path, why: &str) -> Error {
    Error::RecordInvalid {
        path: path.to_path_buf(),
        why: format!("unexpected entry: {why}"),
    }
}

fn ignored_of(path: &Path, e: &Error) -> Ignored {
    Ignored {
        path: path.to_path_buf(),
        code: e.code(),
        why: e.to_string(),
    }
}
