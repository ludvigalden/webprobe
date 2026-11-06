//! The ledger location chain — `$WEBPROBE_LEDGER`, `/run/webprobe`,
//! `/tmp/webprobe` — taken from the host environment, never the CWD.
//! An existing but unusable root is refused, never skipped.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Error;
use crate::liveness::RecordKind;

/// `$WEBPROBE_LEDGER`: the first and only override of the root chain.
pub const ENV_OVERRIDE: &str = "WEBPROBE_LEDGER";

/// The ledger-wide fence file: never unlinked.
pub const FENCE: &str = "fence";
/// The monotonic, never-reused ticket counter.
pub const NEXT_TICKET: &str = "next-ticket";
/// The append-only log of every issued id; reuse is an error.
pub const ISSUED_IDS: &str = "issued-ids";
/// The shared smoothed-CPU history.
pub const USAGE_HISTORY: &str = "usage-history";

pub(crate) const TICKETS: &str = "tickets";
pub(crate) const GRANTS: &str = "grants";
pub(crate) const LEARN: &str = "learn";

const STICKY: u32 = 0o1000;
const WORLD_WRITABLE: u32 = 0o002;

/// What kind of filesystem a candidate root sits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    /// A local disk filesystem: usable.
    Local,
    /// Memory-backed and non-surviving: usable, and reported as such.
    Tmpfs,
    /// Network-backed: refused; locks and counters are unsafe there.
    Network,
}

/// Probes the filesystem kind of a path. The trait is the seam the
/// fixture suite drives instead of a real network mount.
pub trait FsProbe {
    /// The kind of filesystem holding `path`.
    fn kind(&self, path: &Path) -> io::Result<FsKind>;
}

/// The real probe: `statfs` against the network-magic table.
#[derive(Clone, Copy, Debug, Default)]
pub struct StatfsProbe;

impl FsProbe for StatfsProbe {
    fn kind(&self, path: &Path) -> io::Result<FsKind> {
        statfs_kind(path)
    }
}

// Linux statfs f_type values. tmpfs is measured and reported, never
// assumed; a network filesystem never hosts the ledger.
#[cfg(target_os = "linux")]
mod magic {
    pub(crate) const NETWORK: &[(i64, &str)] = &[
        (0x6969, "nfs"),
        (0x517b, "smb"),
        (0xff53_4d42, "cifs"),
        (0xfe53_4d42, "smb2"),
        (0x564c, "ncp"),
        (0x7375_7245, "coda"),
        (0x0102_1997, "9p"),
        (0x6b41_4653, "afs"),
        (0x00c3_6400, "ceph"),
        (0x7461_636f, "ocfs2"),
        (0x0116_1970, "gfs2"),
        (0x0bd0_0bd0, "lustre"),
    ];
    pub(crate) const TMPFS: i64 = 0x0102_1994;
}

#[cfg(target_os = "linux")]
fn statfs_kind(path: &Path) -> io::Result<FsKind> {
    use std::os::unix::ffi::OsStrExt;
    let mut c = path.as_os_str().as_bytes().to_vec();
    c.push(0);
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer.
    let rc = unsafe { libc::statfs(c.as_ptr().cast::<libc::c_char>(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let kind = st.f_type as i64;
    if magic::NETWORK.iter().any(|(m, _)| *m == kind) {
        return Ok(FsKind::Network);
    }
    if kind == magic::TMPFS {
        return Ok(FsKind::Tmpfs);
    }
    Ok(FsKind::Local)
}

#[cfg(target_os = "macos")]
fn statfs_kind(path: &Path) -> io::Result<FsKind> {
    use std::os::unix::ffi::OsStrExt;
    let mut c = path.as_os_str().as_bytes().to_vec();
    c.push(0);
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` is a valid out pointer.
    let rc = unsafe { libc::statfs(c.as_ptr().cast::<libc::c_char>(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let name: Vec<u8> = st
        .f_fstypename
        .iter()
        .copied()
        .take_while(|b| *b != 0)
        .collect();
    match name.as_slice() {
        b"nfs" | b"smbfs" | b"afpfs" | b"webdav" | b"cifs" => Ok(FsKind::Network),
        _ => Ok(FsKind::Local),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn statfs_kind(_path: &Path) -> io::Result<FsKind> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no statfs network probe on this platform",
    ))
}

/// A fixture-driven probe: paths under a mapped prefix report the
/// mapped kind, everything else the default.
#[derive(Clone, Debug)]
pub struct SeamProbe {
    map: Vec<(PathBuf, FsKind)>,
    default: FsKind,
}

impl SeamProbe {
    /// A probe answering `default` everywhere except under mappings.
    pub fn new(default: FsKind) -> Self {
        Self {
            map: Vec::new(),
            default,
        }
    }

    /// Reports `kind` for every path under `prefix`.
    pub fn map(mut self, prefix: impl Into<PathBuf>, kind: FsKind) -> Self {
        self.map.push((prefix.into(), kind));
        self
    }
}

impl FsProbe for SeamProbe {
    fn kind(&self, path: &Path) -> io::Result<FsKind> {
        for (prefix, kind) in &self.map {
            if path.starts_with(prefix) {
                return Ok(*kind);
            }
        }
        Ok(self.default)
    }
}

/// The candidate roots the chain walks, in order.
#[derive(Clone, Debug)]
pub struct Candidates {
    /// The raw `$WEBPROBE_LEDGER` value, when the variable is set.
    /// Set-but-empty is invalid: an explicit misconfiguration is never
    /// read as "unset".
    pub override_env: Option<String>,
    /// `/run/webprobe`, or `None` where it is not a candidate (darwin:
    /// `/tmp` is host-global and `$TMPDIR` is deliberately not used,
    /// because the budget is host-wide).
    pub run_root: Option<PathBuf>,
    /// `/tmp/webprobe`, the weaker fallback root.
    pub tmp_root: PathBuf,
}

impl Candidates {
    /// The chain as the environment and platform define it.
    pub fn from_env() -> Self {
        Self {
            override_env: std::env::var(ENV_OVERRIDE).ok(),
            run_root: default_run_root(),
            tmp_root: PathBuf::from("/tmp/webprobe"),
        }
    }

    /// A chain whose override is pre-set (fixtures and tests).
    pub fn with_override(root: impl Into<String>) -> Self {
        Self {
            override_env: Some(root.into()),
            run_root: default_run_root(),
            tmp_root: PathBuf::from("/tmp/webprobe"),
        }
    }
}

#[cfg(target_os = "macos")]
fn default_run_root() -> Option<PathBuf> {
    None
}

#[cfg(not(target_os = "macos"))]
fn default_run_root() -> Option<PathBuf> {
    Some(PathBuf::from("/run/webprobe"))
}

/// Locates the ledger from the process environment.
///
/// The real roots (`/run/webprobe`, `/tmp/webprobe`) are created when
/// missing and usable; the fixture suite drives [`locate_with`] with
/// injected roots instead of touching them.
pub fn locate() -> Result<Ledger, Error> {
    locate_with(&Candidates::from_env(), &StatfsProbe)
}

/// Locates the ledger through explicit candidates and a probe seam.
pub fn locate_with(candidates: &Candidates, probe: &dyn FsProbe) -> Result<Ledger, Error> {
    if let Some(value) = &candidates.override_env {
        let path = Path::new(value);
        if !path.is_absolute() {
            return Err(Error::OverrideInvalid {
                value: value.clone(),
            });
        }
        return open_root(path, Shape::Override, probe).map_err(RootFail::into_error);
    }
    if let Some(run) = &candidates.run_root {
        match open_root(run, Shape::Nested, probe) {
            Ok(ledger) => return Ok(ledger),
            // An existing-but-unusable root is a refusal, never a
            // fall-through to the weaker root; only a root that cannot
            // come to exist moves the chain on.
            Err(RootFail::Refused(e)) => return Err(e),
            Err(RootFail::CannotExist(_)) => {}
        }
    }
    match open_root(&candidates.tmp_root, Shape::Flat, probe) {
        Ok(ledger) => Ok(ledger),
        Err(RootFail::Refused(e)) | Err(RootFail::CannotExist(e)) => Err(e),
    }
}

/// What a non-creating look at the ledger chain found: the root
/// [`locate`] would use, and whether it stands there already.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Inspected {
    /// The root the chain settles on.
    pub root: PathBuf,
    /// `false` when the root is absent and [`locate`] would create it.
    pub present: bool,
}

/// What opening the chain's present root found: the settled root, and
/// the ledger over it — `None` when the root does not exist yet. A
/// returned ledger is never laid out, so holding one writes nothing.
#[derive(Debug)]
pub struct Opened {
    /// The root the chain settles on.
    pub root: PathBuf,
    /// The root as a ledger; `None` when nothing stands there yet.
    pub ledger: Option<Ledger>,
}

/// Walks the same chain as [`locate`] and judges each root the same
/// way, but creates, widens and writes nothing: a missing root, layout
/// directory or shared file only has to be creatable. The answer is the
/// root a leasing verb would use, or the refusal it would raise.
pub fn inspect() -> Result<Inspected, Error> {
    inspect_with(&Candidates::from_env(), &StatfsProbe)
}

/// [`inspect`] through explicit candidates and a probe seam.
pub fn inspect_with(candidates: &Candidates, probe: &dyn FsProbe) -> Result<Inspected, Error> {
    walk(candidates, probe).map(|found| found.inspected)
}

/// Opens the chain's present root as a ledger, without creating,
/// widening or writing anything: every check [`locate`] makes on an
/// existing root, and a missing root is only reported, never made. The
/// answer names the root the chain settled on even when no ledger
/// stands there yet.
pub fn open_present() -> Result<Opened, Error> {
    open_present_with(&Candidates::from_env(), &StatfsProbe)
}

/// [`open_present`] through explicit candidates and a probe seam.
pub fn open_present_with(candidates: &Candidates, probe: &dyn FsProbe) -> Result<Opened, Error> {
    walk(candidates, probe).map(|found| Opened {
        root: found.inspected.root,
        ledger: found.ledger,
    })
}

/// What one walk of the chain found: the settled root, whether it
/// stands there, and — when it does — the ledger over it, constructed
/// but never laid out.
struct Found {
    inspected: Inspected,
    ledger: Option<Ledger>,
}

/// The chain walk every read-only entry point shares.
fn walk(candidates: &Candidates, probe: &dyn FsProbe) -> Result<Found, Error> {
    if let Some(value) = &candidates.override_env {
        let path = Path::new(value);
        if !path.is_absolute() {
            return Err(Error::OverrideInvalid {
                value: value.clone(),
            });
        }
        return look(path, Shape::Override, probe).map_err(RootFail::into_error);
    }
    if let Some(run) = &candidates.run_root {
        match look(run, Shape::Nested, probe) {
            Ok(found) => return Ok(found),
            // An existing-but-unusable root is a refusal, never a
            // fall-through to the weaker root; only a root that cannot
            // come to exist moves the chain on.
            Err(RootFail::Refused(e)) => return Err(e),
            Err(RootFail::CannotExist(_)) => {}
        }
    }
    match look(&candidates.tmp_root, Shape::Flat, probe) {
        Ok(found) => Ok(found),
        Err(RootFail::Refused(e)) | Err(RootFail::CannotExist(e)) => Err(e),
    }
}

/// [`open_root`]'s judgement without its effects.
fn look(path: &Path, shape: Shape, probe: &dyn FsProbe) -> Result<Found, RootFail> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(RootFail::Refused(Error::Unusable {
                    path: path.to_path_buf(),
                    why: "the root is a symlink; the ledger must be a real directory".to_string(),
                }));
            }
            if !ft.is_dir() {
                return Err(RootFail::Refused(Error::Unusable {
                    path: path.to_path_buf(),
                    why: "the root is not a directory".to_string(),
                }));
            }
            verify_trusted(path, &md)?;
            verify_not_network(path, probe)?;
            look_layout(path, shape.layout(&md))?;
            Ok(Found {
                inspected: Inspected {
                    root: path.to_path_buf(),
                    present: true,
                },
                ledger: Some(Ledger::new(path, shape.layout(&md))),
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().unwrap_or(path);
            let creatable = fs::symlink_metadata(parent).is_ok_and(|md| md.is_dir())
                && may_write(parent).is_ok();
            if !creatable {
                return Err(RootFail::CannotExist(Error::Unusable {
                    path: path.to_path_buf(),
                    why: format!(
                        "cannot create the root: {} is no writable directory",
                        parent.display()
                    ),
                }));
            }
            verify_not_network(parent, probe)?;
            Ok(Found {
                inspected: Inspected {
                    root: path.to_path_buf(),
                    present: false,
                },
                ledger: None,
            })
        }
        Err(e) => Err(RootFail::Refused(Error::Unusable {
            path: path.to_path_buf(),
            why: format!("cannot inspect the root: {e}"),
        })),
    }
}

/// [`Ledger::ensure_layout`]'s checks on an existing root, read-only:
/// anything missing must be creatable, anything present must be what
/// the layout puts there.
fn look_layout(root: &Path, layout: Layout) -> Result<(), Error> {
    let unusable = |path: PathBuf, why: String| Error::Unusable { path, why };
    let mut missing = false;
    for name in [TICKETS, GRANTS, LEARN] {
        let dir = root.join(name);
        match (layout, fs::symlink_metadata(&dir)) {
            (Layout::Nested, Ok(md)) => {
                if !md.file_type().is_dir() || md.file_type().is_symlink() {
                    return Err(unusable(dir, "not a real directory".to_string()));
                }
                verify_trusted(&dir, &md)?;
            }
            (Layout::Nested, Err(e)) if e.kind() == io::ErrorKind::NotFound => missing = true,
            (Layout::Nested, Err(e)) => {
                return Err(unusable(dir, format!("cannot inspect the directory: {e}")));
            }
            (Layout::Flat, Ok(_)) => {
                return Err(unusable(
                    dir,
                    "a flat ledger root must not hold subdirectories".to_string(),
                ));
            }
            (Layout::Flat, Err(_)) => {}
        }
    }
    for name in [FENCE, NEXT_TICKET, ISSUED_IDS, USAGE_HISTORY] {
        let path = root.join(name);
        match fs::symlink_metadata(&path) {
            Ok(md) if md.file_type().is_file() => {
                may_write(&path).map_err(|e| {
                    unusable(path.clone(), format!("cannot open the shared file: {e}"))
                })?;
            }
            Ok(_) => {
                return Err(unusable(
                    path,
                    "the shared file is not a regular file".to_string(),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => missing = true,
            Err(e) => {
                return Err(unusable(
                    path,
                    format!("cannot inspect the shared file: {e}"),
                ));
            }
        }
    }
    if missing {
        may_write(root).map_err(|e| {
            unusable(
                root.to_path_buf(),
                format!("its missing files cannot be created: {e}"),
            )
        })?;
    }
    Ok(())
}

/// Whether the effective user may write `path` (and search it, for a
/// directory), asked of the kernel without opening anything.
fn may_write(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let mut c = path.as_os_str().as_bytes().to_vec();
    c.push(0);
    let mode = if fs::symlink_metadata(path).is_ok_and(|md| md.is_dir()) {
        libc::W_OK | libc::X_OK
    } else {
        libc::W_OK
    };
    // SAFETY: `c` is NUL-terminated; faccessat only reads it.
    let rc = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c.as_ptr().cast::<libc::c_char>(),
            mode,
            libc::AT_EACCESS,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

enum RootFail {
    /// The root exists (or was created) and something about it is
    /// wrong: refuse, name it, never fall through.
    Refused(Error),
    /// The root does not exist and cannot be created.
    CannotExist(Error),
}

impl RootFail {
    fn into_error(self) -> Error {
        match self {
            RootFail::Refused(e) | RootFail::CannotExist(e) => e,
        }
    }
}

impl From<Error> for RootFail {
    fn from(e: Error) -> Self {
        RootFail::Refused(e)
    }
}

#[derive(Clone, Copy)]
enum Shape {
    /// `/tmp/webprobe`: flat, shared, created `1777`.
    Flat,
    /// `/run/webprobe`: nested, created `1777` (root or an admin).
    Nested,
    /// `$WEBPROBE_LEDGER`: created private (`0700`) when missing; an
    /// existing world-writable root is laid out flat like `/tmp`.
    Override,
}

impl Shape {
    fn create_mode(self) -> u32 {
        match self {
            Shape::Flat | Shape::Nested => 0o1777,
            Shape::Override => 0o700,
        }
    }

    fn layout(self, md: &fs::Metadata) -> Layout {
        match self {
            Shape::Flat => Layout::Flat,
            Shape::Nested => Layout::Nested,
            Shape::Override if md.mode() & WORLD_WRITABLE != 0 => Layout::Flat,
            Shape::Override => Layout::Nested,
        }
    }
}

fn open_root(path: &Path, shape: Shape, probe: &dyn FsProbe) -> Result<Ledger, RootFail> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(RootFail::Refused(Error::Unusable {
                    path: path.to_path_buf(),
                    why: "the root is a symlink; the ledger must be a real directory".to_string(),
                }));
            }
            if !ft.is_dir() {
                return Err(RootFail::Refused(Error::Unusable {
                    path: path.to_path_buf(),
                    why: "the root is not a directory".to_string(),
                }));
            }
            verify_trusted(path, &md)?;
            verify_not_network(path, probe)?;
            let ledger = Ledger::new(path, shape.layout(&md));
            ledger.ensure_layout()?;
            Ok(ledger)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Parents are never invented, so a missing parent is a root
            // that cannot come to exist.
            match fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {
                    // Set explicitly: the umask must not narrow a
                    // shared root.
                    set_mode(path, shape.create_mode())?;
                    verify_not_network(path, probe)?;
                    let md = fs::symlink_metadata(path).map_err(|e| Error::Unusable {
                        path: path.to_path_buf(),
                        why: format!("cannot inspect the created root: {e}"),
                    })?;
                    let ledger = Ledger::new(path, shape.layout(&md));
                    ledger.ensure_layout()?;
                    Ok(ledger)
                }
                Err(e) => Err(RootFail::CannotExist(Error::Unusable {
                    path: path.to_path_buf(),
                    why: format!("cannot create the root: {e}"),
                })),
            }
        }
        Err(e) => Err(RootFail::Refused(Error::Unusable {
            path: path.to_path_buf(),
            why: format!("cannot inspect the root: {e}"),
        })),
    }
}

/// A shared (world-writable) root must carry the sticky bit, or any
/// user could delete our fence and lock files; a private root must be
/// owned by root or by us.
fn verify_trusted(path: &Path, md: &fs::Metadata) -> Result<(), Error> {
    let mode = md.mode();
    if mode & WORLD_WRITABLE != 0 {
        if mode & STICKY == 0 {
            return Err(Error::Unusable {
                path: path.to_path_buf(),
                why: "the root is world-writable without the sticky bit".to_string(),
            });
        }
        return Ok(());
    }
    // SAFETY: geteuid cannot fail.
    let euid = unsafe { libc::geteuid() };
    if md.uid() != 0 && md.uid() != euid {
        return Err(Error::Unusable {
            path: path.to_path_buf(),
            why: format!("the root is owned by uid {} and is not shared", md.uid()),
        });
    }
    Ok(())
}

fn verify_not_network(path: &Path, probe: &dyn FsProbe) -> Result<(), Error> {
    match probe.kind(path) {
        Ok(FsKind::Network) => Err(Error::Unusable {
            path: path.to_path_buf(),
            why: "the root is on a network filesystem".to_string(),
        }),
        Ok(_) => Ok(()),
        Err(e) => Err(Error::Unusable {
            path: path.to_path_buf(),
            why: format!("cannot probe the root's filesystem: {e}"),
        }),
    }
}

/// How the ledger names its files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Flat: every file at the root, the uid in the name.
    Flat,
    /// Nested: `tickets/`, `grants/` and `learn/` under the root.
    Nested,
}

/// A located, laid-out ledger.
#[derive(Debug)]
pub struct Ledger {
    root: PathBuf,
    layout: Layout,
    uid: u32,
}

impl Ledger {
    fn new(root: &Path, layout: Layout) -> Self {
        Self {
            root: root.to_path_buf(),
            layout,
            uid: unsafe { libc::geteuid() },
        }
    }

    /// The ledger root, absolute.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// How the ledger names its files.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    /// The fence file: one exclusive flock serializes every mutation.
    pub fn fence_path(&self) -> PathBuf {
        self.root.join(FENCE)
    }

    fn shared_path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// The record file of a ticket or grant.
    pub fn record_path(&self, kind: RecordKind, id: &str) -> Result<PathBuf, Error> {
        valid_id(id)?;
        Ok(match self.layout {
            Layout::Nested => self.root.join(kind.dir()).join(format!("{id}.json")),
            Layout::Flat => self
                .root
                .join(format!("{}-{}-{id}.json", kind.flat(), self.uid)),
        })
    }

    /// The never-unlinked liveness lock of a ticket or grant.
    pub fn lock_path(&self, kind: RecordKind, id: &str) -> Result<PathBuf, Error> {
        valid_id(id)?;
        Ok(match self.layout {
            Layout::Nested => self.root.join(kind.dir()).join(format!("{id}.lock")),
            Layout::Flat => self
                .root
                .join(format!("{}-{}-{id}.lock", kind.flat(), self.uid)),
        })
    }

    /// The revocation marker of a grant, written before its record is
    /// deleted so no instant exists where a dead grant is neither live
    /// nor explained.
    pub fn revoked_path(&self, id: &str) -> Result<PathBuf, Error> {
        valid_id(id)?;
        Ok(match self.layout {
            Layout::Nested => self.root.join(GRANTS).join(format!("{id}.revoked")),
            Layout::Flat => self.root.join(format!("grant-{}-{id}.revoked", self.uid)),
        })
    }

    /// Creates the ledger's files and directories idempotently and
    /// proves the fence file is writable.
    pub fn ensure_layout(&self) -> Result<(), Error> {
        let shared = self.world_writable();
        match self.layout {
            Layout::Nested => {
                for name in [TICKETS, GRANTS, LEARN] {
                    let dir = self.root.join(name);
                    match fs::DirBuilder::new().mode(0o700).create(&dir) {
                        Ok(()) => set_mode(&dir, if shared { 0o1777 } else { 0o700 })?,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(Error::Unusable {
                                path: dir,
                                why: format!("cannot create the directory: {e}"),
                            });
                        }
                    }
                    let md = fs::symlink_metadata(&dir).map_err(|e| Error::Unusable {
                        path: dir.clone(),
                        why: format!("cannot inspect the directory: {e}"),
                    })?;
                    if !md.file_type().is_dir() || md.file_type().is_symlink() {
                        return Err(Error::Unusable {
                            path: dir,
                            why: "not a real directory".to_string(),
                        });
                    }
                    verify_trusted(&dir, &md)?;
                }
            }
            Layout::Flat => {
                // Flat means flat: a nested-shaped root under a flat
                // chain is a mixed-generation hazard, refused rather
                // than adopted.
                for name in [TICKETS, GRANTS, LEARN] {
                    let dir = self.root.join(name);
                    if fs::symlink_metadata(&dir).is_ok() {
                        return Err(Error::Unusable {
                            path: dir,
                            why: "a flat ledger root must not hold subdirectories".to_string(),
                        });
                    }
                }
            }
        }
        for name in [FENCE, NEXT_TICKET, ISSUED_IDS, USAGE_HISTORY] {
            let path = self.shared_path(name);
            let file = open_shared(&path, shared)?;
            if name == FENCE {
                // Writing through the fence file is the real
                // writability probe; a byte in it means nothing.
                let len = file
                    .metadata()
                    .map_err(|e| Error::Io {
                        path: path.clone(),
                        why: e,
                    })?
                    .len();
                if len == 0 {
                    use std::io::Write;
                    let mut file = file;
                    file.write_all(b"\n").map_err(|e| Error::Io {
                        path: path.clone(),
                        why: e,
                    })?;
                }
            }
        }
        Ok(())
    }

    fn world_writable(&self) -> bool {
        fs::metadata(&self.root)
            .map(|md| md.mode() & WORLD_WRITABLE != 0)
            .unwrap_or(false)
    }
}

/// Opens a shared state file for read and write, widening it so every
/// user of the ledger can share it. `O_NOFOLLOW` keeps a planted
/// symlink from redirecting the open.
fn open_shared(path: &Path, shared: bool) -> Result<fs::File, Error> {
    use std::fs::OpenOptions;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(if shared { 0o666 } else { 0o600 })
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| Error::Unusable {
            path: path.to_path_buf(),
            why: format!("cannot open the shared file: {e}"),
        })?;
    let md = file.metadata().map_err(|e| Error::Io {
        path: path.to_path_buf(),
        why: e,
    })?;
    if !md.is_file() {
        return Err(Error::Unusable {
            path: path.to_path_buf(),
            why: "the shared file is not a regular file".to_string(),
        });
    }
    if shared {
        // Widening is best-effort: on a file another user created the
        // chmod is refused, and any real denial surfaces as a hard
        // open error for that user — never as a silent split ledger.
        let _ = file.set_permissions(fs::Permissions::from_mode(0o666));
    }
    Ok(file)
}

fn valid_id(id: &str) -> Result<(), Error> {
    let ok = !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidId { id: id.to_string() })
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), Error> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| Error::Unusable {
        path: path.to_path_buf(),
        why: format!("cannot set mode {mode:o}: {e}"),
    })
}

/// Milliseconds since the unix epoch, for marker and evidence lines.
pub(crate) fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
