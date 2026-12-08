//! `webprobe capabilities`: what browser classes this host can offer,
//! as one stable object. webprobe itself takes no ledger lock, starts
//! no browser, contacts no network and writes nothing: relmap, when
//! found, is asked once for both classes with `--no-install`, and it
//! may itself create its hold file and record the choice in the lock
//! of the map root it runs in (it is run from the caller's directory,
//! as a run runs it). An installed build is judged by its record and
//! its binary's presence, never re-hashed: a run's own refusal is
//! authoritative, and `doctor` and `warm` verify fully. `doctor
//! --format json` carries the same object, computed by the same
//! function.

use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use clap::Args;
use webprobe_lease::Class;
use webprobe_report::{Code, Exit, Format, Value, VerdictRecord};

use crate::Failure;
use crate::browsers::resolve::{self, Overrides};
use crate::browsers::served::{self, Served, Unserved};
use crate::browsers::{self, CURRENT, Variant, info, root};
use crate::doctor;
use crate::interrupt::Shared;
use crate::manifest::{Kind, Manifest};
use crate::prune;

/// The object's own version; a field is only ever added within one.
const SCHEMA: i64 = 1;

/// The features this build has, one dotted name each. The list grows
/// additively: a branch that lands a feature appends its name here and
/// nowhere else, and a consumer treats a name it does not know as a
/// feature it does not use.
pub(crate) const FEATURES: &[&str] = &[];

#[derive(Args)]
pub(crate) struct CapabilitiesArgs {
    /// Read the pins from this manifest instead of the one built into
    /// webprobe; local `file://` pins only, and only with
    /// WEBPROBE_BROWSERS_HOME set
    #[arg(long, value_name = "PATH")]
    manifest_file: Option<PathBuf>,
    /// The output encoding; `json` carries the object as `capabilities`
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

pub(crate) fn capabilities(args: CapabilitiesArgs, shared: &Shared) -> Exit {
    let emitter = prune::terminal(args.format);
    let outcome = browsers::manifest_from(args.manifest_file.as_deref()).and_then(|manifest| {
        let overrides = env_overrides(None, None)?;
        let found = compute(&manifest, &overrides)?;
        let mut verdict = VerdictRecord::new(Exit::Pass)
            .with_reason("capabilities computed; availability is data, not a verdict".to_owned())
            .with_field("verb", Value::str("capabilities"))
            .with_field("capabilities", found.value);
        for line in found.lines {
            verdict = verdict.with_line(line);
        }
        Ok(crate::Vetted {
            events: Vec::new(),
            verdict,
        })
    });
    prune::finish(emitter, outcome, shared)
}

/// The object and the text lines that say it.
pub(crate) struct Found {
    pub(crate) value: Value,
    pub(crate) lines: Vec<String>,
}

/// The overrides a run takes from its environment, and the engine and
/// chromium variant it selects there, read through the helpers `run`
/// uses; an unusable value is usage, as for `run`. The flags are the
/// caller's (`doctor` has them).
pub(crate) fn env_overrides(
    browser_path: Option<PathBuf>,
    light_binary: Option<PathBuf>,
) -> Result<Overrides, Failure> {
    let variant = crate::run::variant_flag_or_env(None).map_err(Failure::usage)?;
    let engine = crate::engine_flag_or_env(None).map_err(Failure::usage)?;
    Ok(Overrides {
        browser_path,
        light_binary,
        variant,
        engine,
    })
}

/// The kind a run of `class` resolves, as `resolve::resolve` picks it.
pub(crate) fn kind_of(class: Class, overrides: &Overrides) -> Kind {
    match class {
        Class::Light => Kind::Lightpanda,
        _ => overrides
            .engine
            .kind(overrides.variant.unwrap_or(Variant::Full)),
    }
}

/// One class's standing: where its build would come from, and whether
/// a run could use it now.
pub(crate) struct Standing {
    /// `override`, `served`, `managed`, `installable` or `missing`.
    pub(crate) source: &'static str,
    pub(crate) engine: &'static str,
    pub(crate) variant: Option<&'static str>,
    pub(crate) version: Option<String>,
    pub(crate) download_bytes: Option<u64>,
    pub(crate) cause: Option<String>,
}

pub(crate) fn engine_of(kind: Kind) -> &'static str {
    match kind {
        Kind::Lightpanda => "lightpanda",
        Kind::Chromium | Kind::HeadlessShell => "chromium",
        Kind::Firefox => "firefox",
        Kind::Webkit => "webkit",
    }
}

fn variant_of(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Chromium => Some("full"),
        Kind::HeadlessShell => Some("headless-shell"),
        _ => None,
    }
}

impl Standing {
    /// A run would use it as it stands: not `installable`, which first
    /// downloads, and not `missing`.
    pub(crate) fn available(&self) -> bool {
        matches!(self.source, "override" | "served" | "managed")
    }

    fn new(kind: Kind, source: &'static str, version: Option<String>) -> Self {
        Self {
            source,
            engine: engine_of(kind),
            // An override carries neither a version nor a variant: the
            // file is all it has.
            variant: if source == "override" {
                None
            } else {
                variant_of(kind)
            },
            version,
            download_bytes: None,
            cause: None,
        }
    }

    fn missing(kind: Kind, cause: impl Into<String>) -> Self {
        Self {
            cause: Some(cause.into()),
            ..Self::new(kind, "missing", None)
        }
    }
}

/// What every class is judged against, read once.
pub(crate) struct Inputs<'a> {
    pub(crate) manifest: &'a Manifest,
    pub(crate) overrides: &'a Overrides,
    pub(crate) relmap: Result<Option<served::Relmap>, Failure>,
    /// relmap's answers, one process start for every kind a run of a
    /// class without an override would ask it for.
    asked: Vec<(Kind, Result<Served, Unserved>)>,
    /// The install root, or why it is unusable: a root that cannot be
    /// had matters only to a class that falls to the managed install.
    pub(crate) root: Result<PathBuf, String>,
}

impl<'a> Inputs<'a> {
    /// Only a malformed root override is usage, as for every browsers
    /// verb; any other trouble with the root is the managed install's
    /// cause.
    pub(crate) fn read(manifest: &'a Manifest, overrides: &'a Overrides) -> Result<Self, Failure> {
        let root = match root::install_root() {
            Ok(root) => root::refuse_shared(&root)
                .map(|()| root)
                .map_err(|failure| failure.message),
            Err(failure) if failure.exit == Exit::Usage => return Err(failure),
            Err(failure) => Err(failure.message),
        };
        let relmap = served::locate();
        let mut kinds = Vec::new();
        if let Ok(Some(_)) = &relmap {
            for class in [Class::Light, Class::Full] {
                let kind = kind_of(class, overrides);
                if resolve::given(class, overrides).is_none()
                    && matches!(served::serves(kind), Ok(true))
                {
                    kinds.push(kind);
                }
            }
        }
        let asked = match &relmap {
            Ok(Some(relmap)) if !kinds.is_empty() => {
                let answers = served::ask_many(relmap, &kinds, true);
                kinds.into_iter().zip(answers).collect()
            }
            _ => Vec::new(),
        };
        Ok(Self {
            manifest,
            overrides,
            relmap,
            asked,
            root,
        })
    }
}

/// The whole object, computed without a lock, a launch or the network.
/// `Err` only for a usage error (a malformed install root).
pub(crate) fn compute(manifest: &Manifest, overrides: &Overrides) -> Result<Found, Failure> {
    let inputs = Inputs::read(manifest, overrides)?;
    let full_kind = kind_of(Class::Full, overrides);
    let light = standing(Class::Light, Kind::Lightpanda, &inputs);
    let full = standing(Class::Full, full_kind, &inputs);
    // The other engines are listed from managed installs alone and
    // never ask relmap: they are not advertised by default. One that is
    // installed and broken is listed, unavailable, with its cause.
    let others: Vec<(Kind, Standing)> = [Kind::Firefox, Kind::Webkit]
        .into_iter()
        .filter(|kind| *kind != full_kind && inputs.root.is_ok())
        .filter_map(|kind| match managed(kind, &inputs) {
            Ok(Some(version)) => Some((kind, Standing::new(kind, "managed", Some(version)))),
            Ok(None) => None,
            Err(cause) => Some((kind, Standing::missing(kind, cause))),
        })
        .collect();
    let lease = lease();
    let platform = match browsers::host_platform() {
        Ok((os, arch)) => format!("{}-{}", os.spelling(), arch.spelling()),
        Err(_) => format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
    };
    let mut lines = vec![format!(
        "capabilities schema {SCHEMA}, webprobe {}, {platform}",
        env!("CARGO_PKG_VERSION")
    )];
    lines.push(lease.line);
    lines.push(class_line("light", &light));
    lines.push(class_line("full", &full));
    for (_, standing) in &others {
        lines.push(class_line("full (other engine)", standing));
    }
    lines.push(if FEATURES.is_empty() {
        "features none".to_owned()
    } else {
        format!("features {}", FEATURES.join(" "))
    });
    let value = Value::Map(vec![
        ("schema".to_owned(), Value::int(SCHEMA)),
        ("webprobe".to_owned(), Value::str(env!("CARGO_PKG_VERSION"))),
        (
            "schema_version".to_owned(),
            Value::int(webprobe_vet::schema::VERSION as i64),
        ),
        (
            "schema_digest".to_owned(),
            Value::str(crate::session::schema_digest()),
        ),
        ("platform".to_owned(), Value::str(platform)),
        ("lease".to_owned(), lease.value),
        (
            "classes".to_owned(),
            Value::Map(vec![
                ("light".to_owned(), class_value(&light, None)),
                (
                    "full".to_owned(),
                    class_value(
                        &full,
                        Some(Value::List(
                            others
                                .iter()
                                .map(|(_, standing)| class_value(standing, None))
                                .collect(),
                        )),
                    ),
                ),
            ]),
        ),
        (
            "features".to_owned(),
            Value::List(FEATURES.iter().map(|name| Value::str(*name)).collect()),
        ),
    ]);
    Ok(Found { value, lines })
}

fn class_value(standing: &Standing, others: Option<Value>) -> Value {
    let mut fields = vec![
        ("available".to_owned(), Value::Bool(standing.available())),
        ("source".to_owned(), Value::str(standing.source)),
        ("engine".to_owned(), Value::str(standing.engine)),
        (
            "version".to_owned(),
            Value::opt_str(standing.version.as_deref()),
        ),
        ("variant".to_owned(), Value::opt_str(standing.variant)),
        (
            "download_bytes".to_owned(),
            standing.download_bytes.map_or(Value::Null, |bytes| {
                Value::int(bytes.min(i64::MAX as u64) as i64)
            }),
        ),
        (
            "cause".to_owned(),
            Value::opt_str(standing.cause.as_deref()),
        ),
    ];
    if let Some(others) = others {
        fields.push(("other_engines".to_owned(), others));
    }
    Value::Map(fields)
}

fn class_line(class: &str, standing: &Standing) -> String {
    let engine = standing.engine;
    let mut line = format!(
        "class {class} {} source {} engine {engine}",
        if standing.available() {
            "available"
        } else {
            "unavailable"
        },
        standing.source
    );
    if let Some(version) = &standing.version {
        line.push_str(&format!(" version {version}"));
    }
    if let Some(variant) = standing.variant {
        line.push_str(&format!(" variant {variant}"));
    }
    if let Some(bytes) = standing.download_bytes {
        line.push_str(&format!(" (first use downloads {bytes} bytes)"));
    }
    if let Some(cause) = &standing.cause {
        line.push_str(&format!(": {cause}"));
    }
    line
}

/// Where a run of `class` on `kind` would get its build, in the order
/// a run takes: an override, a build relmap serves, the managed install.
pub(crate) fn standing(class: Class, kind: Kind, inputs: &Inputs<'_>) -> Standing {
    if let Some((given, _)) = resolve::given(class, inputs.overrides) {
        return match override_usable(class, &given) {
            Ok(()) => Standing::new(kind, "override", None),
            Err(failure) => Standing::missing(kind, failure.message),
        };
    }
    let relmap = match &inputs.relmap {
        Err(failure) => return Standing::missing(kind, failure.message.clone()),
        Ok(relmap) => relmap.as_ref(),
    };
    if relmap.is_some() {
        match served::serves(kind) {
            Err(failure) => return Standing::missing(kind, failure.message),
            Ok(false) => {}
            Ok(true) => {
                return match inputs.asked.iter().find(|(asked, _)| *asked == kind) {
                    Some((_, answer)) => from_relmap(class, kind, answer, inputs.manifest),
                    None => Standing::missing(kind, "relmap was not asked for this build"),
                };
            }
        }
    }
    match managed(kind, inputs) {
        Ok(Some(version)) => Standing::new(kind, "managed", Some(version)),
        Ok(None) => {
            let root = inputs.root.as_ref().map_or(Path::new(""), |root| root);
            Standing::missing(kind, absent(class, kind, relmap.is_none(), root))
        }
        Err(cause) => Standing::missing(kind, cause),
    }
}

/// What relmap answered under `--no-install`: served, installable, or
/// its refusal, which a run would stop on.
fn from_relmap(
    class: Class,
    kind: Kind,
    answer: &Result<Served, Unserved>,
    manifest: &Manifest,
) -> Standing {
    match answer {
        Ok(found) => {
            if !info::is_executable(&found.binary) {
                return Standing::missing(
                    kind,
                    format!(
                        "{}: the served {} is missing or not executable",
                        missing_code(class).spelling(),
                        found.binary.display()
                    ),
                );
            }
            // A run takes the entry's hold file read-write.
            match lock_usable(&found.hold) {
                Ok(()) => Standing::new(kind, "served", Some(found.version.clone())),
                Err(cause) => Standing::missing(kind, cause),
            }
        }
        Err(Unserved::Installable(_)) => {
            let (version, bytes) = pinned(manifest, kind).unzip();
            Standing {
                download_bytes: bytes,
                ..Standing::new(kind, "installable", version)
            }
        }
        Err(Unserved::Refused(failure)) => Standing::missing(kind, failure.message.clone()),
    }
}

/// Whether a run could take this lock as it does: opened read-write,
/// created when absent. Nothing is created or changed here: an existing
/// lock is opened and closed, an absent one has its directory asked
/// whether it is writable.
fn lock_usable(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let cannot = |error: &dyn std::fmt::Display| {
        format!(
            "browsers: {}: {error}; a run takes this lock read-write, so its directory must be \
             writable",
            path.display()
        )
    };
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let dir = path.parent().unwrap_or(Path::new("/"));
            let c = std::ffi::CString::new(dir.as_os_str().as_bytes())
                .map_err(|error| cannot(&error))?;
            // SAFETY: `c` is a valid NUL-terminated path for the call.
            if unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0 {
                Ok(())
            } else {
                Err(cannot(&std::io::Error::last_os_error()))
            }
        }
        Err(error) => Err(cannot(&error)),
    }
}

/// The version and size of the newest build the manifest pins for
/// `kind` on this host: what relmap would download on first use.
fn pinned(manifest: &Manifest, kind: Kind) -> Option<(String, u64)> {
    let (os, arch) = browsers::host_platform().ok()?;
    manifest
        .entries()
        .iter()
        .rfind(|entry| entry.kind() == kind && entry.os() == os && entry.arch() == arch)
        .map(|entry| (entry.version().to_owned(), entry.size()))
}

/// The code an unusable binary for `class` is refused with.
fn missing_code(class: Class) -> Code {
    match class {
        Class::Light => Code::LightpandaMissing,
        _ => Code::BrowserInstallMissing,
    }
}

/// An override a run would take: the checks of `resolve::overridden`
/// short of hashing the file.
fn override_usable(class: Class, given: &Path) -> Result<(), Failure> {
    let code = match class {
        Class::Light => Code::LightpandaMissing,
        _ => Code::BrowserPathMissing,
    };
    let missing =
        |why: &str| Failure::coded(code, format!("the override {} {why}", given.display()));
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
    Ok(())
}

/// The managed `current` build of `kind`, when it has one whose record
/// is whole and names the manifest's pin and whose binary is there:
/// `Ok(None)` for nothing installed, an error for one that is broken.
pub(crate) fn managed(kind: Kind, inputs: &Inputs<'_>) -> Result<Option<String>, String> {
    let root = inputs.root.as_ref().map_err(String::clone)?;
    let kind_dir = root.join(kind.spelling());
    let link = kind_dir.join(CURRENT);
    let broken = |why: String| format!("{}: {why}", missing_code_of(kind).spelling());
    let target = match std::fs::read_link(&link) {
        Ok(target) => target,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(broken(format!("{}: {error}", link.display()))),
    };
    let version = target
        .to_str()
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.starts_with('.'))
        .ok_or_else(|| {
            broken(format!(
                "{} points at `{}`, which is no installed version",
                link.display(),
                target.display()
            ))
        })?
        .to_owned();
    let dir = kind_dir.join(&version);
    let record = doctor::install_record(kind, &version, &dir, inputs.manifest)
        .map_err(|failure| failure.message)?;
    if !info::is_executable(&dir.join(&record.binary)) {
        return Err(broken(format!(
            "{} is missing or not executable",
            dir.join(&record.binary).display()
        )));
    }
    // A run takes the version's in-use lock read-write.
    lock_usable(&kind_dir.join(format!("{version}{}", resolve::INUSE_SUFFIX)))?;
    Ok(Some(version))
}

fn missing_code_of(kind: Kind) -> Code {
    match kind {
        Kind::Lightpanda => Code::LightpandaMissing,
        _ => Code::BrowserInstallMissing,
    }
}

/// Why a class has nothing: the remedy is named.
fn absent(class: Class, kind: Kind, no_relmap: bool, root: &Path) -> String {
    let install = match kind {
        Kind::Lightpanda => "webprobe browsers install --lightpanda".to_owned(),
        Kind::Chromium => "webprobe browsers install".to_owned(),
        other => format!("webprobe browsers install --engine {}", other.spelling()),
    };
    let relmap = if no_relmap {
        format!(
            "relmap is not found ({} unset, no relmap on PATH) and ",
            served::RELMAP_BIN_ENV
        )
    } else {
        String::new()
    };
    format!(
        "{}: {relmap}no managed {} is installed under {}; install relmap, run `{install}`, or \
         give an override",
        missing_code(class).spelling(),
        kind.spelling(),
        root.display()
    )
}

/// The lease's standing on this host.
struct Lease {
    value: Value,
    line: String,
}

#[cfg(not(target_os = "macos"))]
fn lease() -> Lease {
    use webprobe_lease::{Error, Hierarchy, ProcRoots, REMEDY, Source};

    let roots = ProcRoots::host();
    // Null where no cgroup filesystem is mounted at all.
    let cgroup = match roots.hierarchy() {
        Hierarchy::Legacy => Some("v1"),
        _ if roots.cgroup_root().join("cgroup.controllers").is_file() => Some("v2"),
        _ => None,
    };
    let refused = |error: Error| {
        let remedy = matches!(error, Error::DelegationMissing { .. }).then_some(REMEDY);
        let cause = match &error {
            Error::DelegationMissing { why } => format!("{}: {why}", error.code()),
            other => other.to_string(),
        };
        Lease {
            line: format!("lease unsupported: {cause}"),
            value: Value::Map(vec![
                ("supported".to_owned(), Value::Bool(false)),
                ("cgroup".to_owned(), Value::opt_str(cgroup)),
                ("budget".to_owned(), Value::Null),
                ("cause".to_owned(), Value::str(cause)),
                ("remedy".to_owned(), Value::opt_str(remedy)),
            ]),
        }
    };
    if let Err(error) = webprobe_lease::delegation(&roots) {
        return refused(error);
    }
    match webprobe_lease::probe_host(&Source::host()) {
        Err(error) => refused(error),
        Ok(probe) => {
            let budget = probe.admission.budget;
            let mem_mib = (budget.memory_bytes >> 20) as i64;
            let millicores = budget.millicores as i64;
            Lease {
                line: format!(
                    "lease supported (cgroup {}), budget {mem_mib} MiB and {millicores} mc",
                    cgroup.unwrap_or("?")
                ),
                value: Value::Map(vec![
                    ("supported".to_owned(), Value::Bool(true)),
                    ("cgroup".to_owned(), Value::opt_str(cgroup)),
                    (
                        "budget".to_owned(),
                        Value::Map(vec![
                            ("mem_mib".to_owned(), Value::int(mem_mib)),
                            ("millicores".to_owned(), Value::int(millicores)),
                        ]),
                    ),
                    ("cause".to_owned(), Value::Null),
                    ("remedy".to_owned(), Value::Null),
                ]),
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn lease() -> Lease {
    let cause = "the lease is Linux-only: no darwin release exists and the memory guard has no \
                 darwin source"
        .to_owned();
    Lease {
        line: format!("lease unsupported: {cause}"),
        value: Value::Map(vec![
            ("supported".to_owned(), Value::Bool(false)),
            ("cgroup".to_owned(), Value::Null),
            ("budget".to_owned(), Value::Null),
            ("cause".to_owned(), Value::str(cause)),
            (
                "remedy".to_owned(),
                Value::str("run webprobe on a Linux host with cgroup delegation"),
            ),
        ]),
    }
}
