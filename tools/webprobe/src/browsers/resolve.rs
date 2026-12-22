//! Which binary a run launches: exactly one per class, trusted by
//! name, or a named refusal. An explicit override wins; else the build
//! relmap serves, when relmap is found; else the managed install. PATH
//! is never consulted for a browser, only for relmap.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_lease::Class;
use webprobe_report::Code;

use super::info::{self, Info};
use super::served::{self, Unserved};
use super::{CURRENT, Variant, root};
use crate::Failure;
use crate::manifest::{self, Kind};

/// The full-class override; the `--browser-path` flag wins over it.
pub(crate) const BROWSER_PATH_ENV: &str = "WEBPROBE_BROWSER_PATH";
/// The light-class override; the `--light-binary` flag wins over it.
pub(crate) const LIGHT_BINARY_ENV: &str = "WEBPROBE_LIGHT_BINARY";
/// The chromium variant a run selects; the `--variant` flag wins over
/// it. `headless-shell` is chosen only through this, never
/// automatically.
pub(crate) const VARIANT_ENV: &str = "WEBPROBE_VARIANT";
/// The engine a run selects beside the class; the `--engine` flag wins
/// over it. `firefox` and `webkit` are chosen only through this, never
/// automatically.
pub(crate) const ENGINE_ENV: &str = "WEBPROBE_ENGINE";

/// A version's in-use lock is `<version>` plus this, beside the
/// version directory, so removing a version never unlinks its lock.
pub(crate) const INUSE_SUFFIX: &str = ".inuse.lock";

/// How long a run waits for a version's in-use lock while a prune holds
/// it exclusively.
const INUSE_WAIT_MS: u64 = 10_000;
const INUSE_POLL_MS: u64 = 100;

/// Where a resolved binary came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Override,
    Served,
    Managed,
    /// A browser somebody else started; there is no binary to resolve.
    Attached,
}

impl Source {
    pub(crate) fn spelling(self) -> &'static str {
        match self {
            Source::Override => "override",
            Source::Served => "served",
            Source::Managed => "managed",
            Source::Attached => "attached",
        }
    }
}

/// The one binary a run may launch.
pub(crate) struct Resolved {
    pub(crate) class: Class,
    pub(crate) source: Source,
    /// The canonical path launched.
    pub(crate) path: PathBuf,
    /// The override as given, before symlinks resolved.
    given: Option<PathBuf>,
    pub(crate) sha256: String,
    /// The managed or served build's kind and version.
    installed: Option<(Kind, String)>,
    /// The managed or served chromium variant, `full` or
    /// `headless-shell`; an override resolves no variant.
    variant: Option<&'static str>,
    /// The lock held shared for the run: a managed version's in-use
    /// lock, or a served entry's hold file.
    inuse_path: Option<PathBuf>,
    /// The managed version's directory and the policy path its record
    /// names; an override and a served build have neither.
    pub(crate) version_dir: Option<PathBuf>,
    pub(crate) policy_path: Option<String>,
    /// What relmap answered, for a served build.
    served: Option<Value>,
}

impl Resolved {
    /// The browser listening at a debugging endpoint: nothing here to
    /// verify, lock or start.
    pub(crate) fn attached() -> Self {
        Self {
            class: Class::Full,
            source: Source::Attached,
            path: PathBuf::new(),
            given: None,
            sha256: String::new(),
            installed: None,
            variant: None,
            inuse_path: None,
            version_dir: None,
            policy_path: None,
            served: None,
        }
    }

    /// The managed or served build's version; an override's is unknown.
    pub(crate) fn version(&self) -> Option<&str> {
        self.installed.as_ref().map(|(_, version)| version.as_str())
    }

    /// The tokens a result's `cache_key` pins: class, engine, version
    /// and variant. `None` where the version is unknown, as for an
    /// override.
    pub(crate) fn pin(&self) -> Option<(&'static str, &str, Option<&'static str>)> {
        let (kind, version) = self.installed.as_ref()?;
        let engine = match kind {
            Kind::Chromium | Kind::HeadlessShell => "chromium",
            other => other.spelling(),
        };
        Some((engine, version.as_str(), self.variant))
    }

    /// The engine a managed or served build resolves to beside the class:
    /// `None` for chromium and its variants, which the class backends
    /// carry alone.
    pub(crate) fn engine(&self) -> Option<super::Engine> {
        self.installed.as_ref().and_then(|(kind, _)| match kind {
            Kind::Firefox => Some(super::Engine::Firefox),
            Kind::Webkit => Some(super::Engine::Webkit),
            _ => None,
        })
    }

    /// Whether this is the headless-shell build: by the managed
    /// variant, or by an override binary's own file name, the only
    /// thing an override carries.
    pub(crate) fn is_headless_shell(&self) -> bool {
        self.variant == Some("headless-shell")
            || self.path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy().to_ascii_lowercase();
                name.contains("headless-shell") || name.contains("headless_shell")
            })
    }

    /// The run record's `browser` object; `launch` stays null until the
    /// leased launch proof fills it.
    pub(crate) fn record(&self) -> Value {
        let binary = self.source != Source::Attached;
        json!({
            "class": self.class.spelling(),
            "source": self.source.spelling(),
            "path": binary.then_some(&self.path),
            "given": self.given,
            "sha256": binary.then_some(&self.sha256),
            "kind": self.installed.as_ref().map(|(kind, _)| kind.spelling()),
            "version": self.installed.as_ref().map(|(_, version)| version.as_str()),
            "engine": self.pin().map(|(engine, _, _)| engine),
            "variant": self.variant,
            "inuse_lock": self.inuse_path,
            "served": self.served,
            "launch": null,
        })
    }
}

/// A version's in-use lock, held shared while a run uses the version;
/// dropping it releases it. The file is never unlinked.
pub(crate) struct InUse {
    _file: File,
}

/// The overrides a run was given on its command line.
pub(crate) struct Overrides {
    pub(crate) browser_path: Option<PathBuf>,
    pub(crate) light_binary: Option<PathBuf>,
    pub(crate) variant: Option<Variant>,
    pub(crate) engine: super::Engine,
}

/// Resolve `class` to one binary: an override, else the build relmap
/// serves when relmap is found, else the managed install. A managed
/// binary's in-use lock, or a served entry's hold file, is taken before
/// the binary is verified, so neither a prune nor relmap's `store gc`
/// can remove it between the check and the launch. A headless-shell
/// variant resolves the shell kind's own build, and an engine beside
/// the class resolves the engine kind's; an override is the caller's
/// explicit choice and an invalid one is refused by name, and a relmap
/// that refuses is a refusal, neither ever replaced by the managed
/// install.
pub(crate) fn resolve(
    class: Class,
    overrides: &Overrides,
) -> Result<(Resolved, Option<InUse>), Failure> {
    let kind = match class {
        Class::Light => {
            // Engines are full-class renderers; the usage refusal in
            // the run path is the primary guard, and this keeps the
            // resolver honest when called without it.
            if overrides.engine != super::Engine::Chromium {
                return Err(Failure::usage(format!(
                    "--engine {} names a full-class engine, but class light resolves lightpanda; \
                     nothing is launched",
                    overrides.engine.spelling()
                )));
            }
            Kind::Lightpanda
        }
        _ => overrides
            .engine
            .kind(overrides.variant.unwrap_or(super::Variant::Full)),
    };
    if let Some((given, _)) = given(class, overrides) {
        return overridden(class, &given).map(|resolved| (resolved, None));
    }
    if let Some(relmap) = served::locate()?
        && served::serves(kind)?
    {
        return from_relmap(class, kind, &relmap).map(|(resolved, hold)| (resolved, Some(hold)));
    }
    managed(class, kind).map(|(resolved, inuse)| (resolved, Some(inuse)))
}

/// The build relmap serves for `kind`, its hold file taken shared for
/// the run before the binary is re-hashed against relmap's record.
pub(crate) fn from_relmap(
    class: Class,
    kind: Kind,
    relmap: &served::Relmap,
) -> Result<(Resolved, InUse), Failure> {
    let served = served::ask(relmap, kind, false).map_err(|unserved| match unserved {
        Unserved::Refused(failure) => failure,
        // Only a `--no-install` question can be answered so.
        Unserved::Installable(cause) => Failure::infra(format!("browsers: relmap: {cause}")),
    })?;
    let hold = take_inuse(&served.hold)?;
    let (path, sha256) = served::checked(&served, missing_code(class))?;
    Ok((
        Resolved {
            class,
            source: Source::Served,
            path,
            given: None,
            sha256,
            installed: Some((kind, served.version.clone())),
            variant: match kind {
                Kind::Chromium => Some("full"),
                Kind::HeadlessShell => Some("headless-shell"),
                Kind::Lightpanda | Kind::Firefox | Kind::Webkit => None,
            },
            inuse_path: Some(served.hold.clone()),
            version_dir: None,
            policy_path: None,
            served: Some(served.record),
        },
        hold,
    ))
}

/// The override `class` is given, flag before environment, and the
/// spelling it came from.
pub(crate) fn given(class: Class, overrides: &Overrides) -> Option<(PathBuf, &'static str)> {
    let (flag, flag_name, env) = match class {
        Class::Light => (&overrides.light_binary, "--light-binary", LIGHT_BINARY_ENV),
        _ => (&overrides.browser_path, "--browser-path", BROWSER_PATH_ENV),
    };
    match flag {
        Some(path) => Some((path.clone(), flag_name)),
        None => std::env::var_os(env).map(|value| (PathBuf::from(value), env)),
    }
}

/// The code an unusable binary for `class` is refused with.
fn missing_code(class: Class) -> Code {
    match class {
        Class::Light => Code::LightpandaMissing,
        _ => Code::BrowserPathMissing,
    }
}

pub(crate) fn overridden(class: Class, given: &Path) -> Result<Resolved, Failure> {
    let missing = |why: &str| {
        Failure::coded(
            missing_code(class),
            format!("the override {} {why}", given.display()),
        )
    };
    if !given.is_absolute() {
        return Err(missing(
            "is not an absolute path; it is never resolved against the working directory",
        ));
    }
    let real = given
        .canonicalize()
        .map_err(|error| missing(&format!("does not resolve: {error}")))?;
    root::refuse_shared_binary(given, &real)?;
    if !info::is_executable(&real) {
        return Err(missing(&format!(
            "resolves to {}, which is not an executable regular file",
            real.display()
        )));
    }
    let sha256 =
        info::sha256_file(&real).map_err(|error| missing(&format!("cannot be read: {error}")))?;
    Ok(Resolved {
        class,
        source: Source::Override,
        path: real,
        given: Some(given.to_path_buf()),
        sha256,
        installed: None,
        variant: None,
        inuse_path: None,
        version_dir: None,
        policy_path: None,
        served: None,
    })
}

pub(crate) fn managed(class: Class, kind: Kind) -> Result<(Resolved, InUse), Failure> {
    let absent = |why: String| match class {
        Class::Light => Failure::coded(Code::LightpandaMissing, why),
        _ => Failure::coded(Code::BrowserInstallMissing, why),
    };
    let root = root::install_root()?;
    root::refuse_shared(&root)?;
    let kind_dir = root.join(kind.spelling());
    let link = kind_dir.join(CURRENT);
    let target = match fs::read_link(&link) {
        Ok(target) => target,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let install = match kind {
                Kind::Lightpanda => "webprobe browsers install --lightpanda".to_owned(),
                Kind::Chromium => "webprobe browsers install".to_owned(),
                Kind::HeadlessShell => {
                    "webprobe browsers install --variant headless-shell".to_owned()
                }
                other => format!("webprobe browsers install --engine {}", other.spelling()),
            };
            return Err(absent(format!(
                "no managed {} is installed under {} and no override is given; install it \
                 with `{install}` or pass an override; nothing is launched",
                kind.spelling(),
                root.display()
            )));
        }
        Err(error) => {
            return Err(absent(format!("{}: {error}", link.display())));
        }
    };
    let version = target
        .to_str()
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.starts_with('.'))
        .ok_or_else(|| {
            absent(format!(
                "{} points at `{}`, which is no installed version",
                link.display(),
                target.display()
            ))
        })?
        .to_owned();
    let version_dir = kind_dir.join(&version);
    match fs::symlink_metadata(&version_dir) {
        Ok(meta) if meta.is_dir() => {}
        _ => {
            return Err(absent(format!(
                "{} points at `{version}`, which is no installed version",
                link.display()
            )));
        }
    }
    let inuse_path = kind_dir.join(format!("{version}{INUSE_SUFFIX}"));
    let inuse = take_inuse(&inuse_path)?;
    let missing = match class {
        Class::Light => Code::LightpandaMissing,
        _ => Code::BrowserInstallMissing,
    };
    let checked = checked(kind, &version, &version_dir, missing)?;
    Ok((
        Resolved {
            class,
            source: Source::Managed,
            path: checked.binary,
            given: None,
            sha256: checked.sha256,
            installed: Some((kind, version)),
            variant: match kind {
                Kind::Chromium => Some("full"),
                Kind::HeadlessShell => Some("headless-shell"),
                Kind::Lightpanda | Kind::Firefox | Kind::Webkit => None,
            },
            inuse_path: Some(inuse_path),
            version_dir: Some(version_dir),
            policy_path: checked.info.policy_path,
            served: None,
        },
        inuse,
    ))
}

/// An installed version that passed every check a launch makes.
pub(crate) struct Checked {
    pub(crate) info: Info,
    /// The canonical binary path.
    pub(crate) binary: PathBuf,
    pub(crate) sha256: String,
}

/// The checks a managed version passes before it may launch: its record
/// reads and names a pinned artifact, and its binary is an executable
/// that still hashes as recorded. Reads only; takes no lock.
pub(crate) fn checked(
    kind: Kind,
    version: &str,
    version_dir: &Path,
    missing: Code,
) -> Result<Checked, Failure> {
    let info = Info::read(version_dir)?;
    verify(&info, kind, version, version_dir)?;
    let binary = version_dir.join(&info.binary);
    if !info::is_executable(&binary) {
        return Err(Failure::coded(
            missing,
            format!("{} is missing or not executable", binary.display()),
        ));
    }
    // The binary itself is no symlink (checked above); this resolves
    // only aliases of the install root, so the record names where the
    // bytes really are, as it does for an override.
    let binary = binary
        .canonicalize()
        .map_err(|error| Failure::infra(format!("browsers: {}: {error}", binary.display())))?;
    let sha256 = info::sha256_file(&binary)
        .map_err(|error| Failure::infra(format!("browsers: {}: {error}", binary.display())))?;
    if sha256 != info.binary_sha256 {
        return Err(Failure::coded(
            Code::BrowserChecksumMismatch,
            format!(
                "{} hashes to {sha256}, its install recorded {}; nothing is launched",
                binary.display(),
                info.binary_sha256
            ),
        ));
    }
    Ok(Checked {
        info,
        binary,
        sha256,
    })
}

/// The record names `current`'s version and a pinned artifact (sha256
/// and size, never the URL, so any installer resolves alike). A local
/// unpinned artifact is trusted only under an explicit install root.
fn verify(info: &Info, kind: Kind, version: &str, dir: &Path) -> Result<(), Failure> {
    let mismatch = |why: String| {
        Failure::coded(
            Code::BrowserChecksumMismatch,
            format!("{}: {why}; nothing is launched", dir.display()),
        )
    };
    if info.kind != kind.spelling() || info.version != version {
        return Err(mismatch(format!(
            "the install records {} {}",
            info.kind, info.version
        )));
    }
    let pins = manifest::embedded()
        .map_err(|error| Failure::infra(format!("browsers: the built-in manifest: {error}")))?;
    let pinned = pins.entries().iter().any(|entry| {
        entry.kind() == kind
            && entry.version() == version
            && entry.sha256() == info.sha256
            && entry.size() == info.size
    });
    if pinned {
        return Ok(());
    }
    if manifest::local_path(&info.url).is_some() {
        if std::env::var_os(root::HOME_ENV).is_some() {
            return Ok(());
        }
        return Err(mismatch(format!(
            "a local install from {} is trusted only under {}",
            info.url,
            root::HOME_ENV
        )));
    }
    Err(mismatch(format!(
        "the recorded artifact (sha256 {}, {} bytes) is not pinned by this build",
        info.sha256, info.size
    )))
}

/// Take `path` shared, waiting a bounded time while a prune holds it
/// exclusively. Created if absent, never unlinked.
fn take_inuse(path: &Path) -> Result<InUse, Failure> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| Failure::infra(format!("browsers: {}: {error}", path.display())))?;
    let started = Instant::now();
    loop {
        // SAFETY: a valid open descriptor and a constant operation.
        let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if taken == 0 {
            return Ok(InUse { _file: file });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(Failure::infra(format!(
                "browsers: locking {}: {error}",
                path.display()
            )));
        }
        if started.elapsed() >= Duration::from_millis(INUSE_WAIT_MS) {
            return Err(Failure::coded(
                Code::BrowserInstallBusy,
                format!(
                    "{} is still held exclusively after {INUSE_WAIT_MS} ms; a prune (or, for a \
                     served build, relmap's store gc) is removing the version",
                    path.display()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(INUSE_POLL_MS));
    }
}
