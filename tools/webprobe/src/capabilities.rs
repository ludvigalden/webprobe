//! `webprobe capabilities`: what browser classes this host can offer,
//! as one stable object. It takes no ledger lock, starts no browser
//! and contacts no network: relmap, when found, is asked with
//! `--no-install`, and an installed build is judged by its record, never
//! re-hashed (`doctor` does that). `doctor --format json` carries the
//! same object, computed by the same function.

use std::path::{Path, PathBuf};

use clap::Args;
use webprobe_lease::Class;
use webprobe_report::{Code, Exit, Format, Value, VerdictRecord};

use crate::Failure;
use crate::browsers::resolve::{self, Overrides};
use crate::browsers::served::{self, Unserved};
use crate::browsers::{self, CURRENT, info, root};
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
        let overrides = Overrides {
            browser_path: None,
            light_binary: None,
            variant: None,
            engine: browsers::Engine::Chromium,
        };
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

/// One class's standing: where its build would come from, and whether
/// a run could use it now.
pub(crate) struct Standing {
    /// `override`, `served`, `managed`, `installable` or `missing`.
    pub(crate) source: &'static str,
    pub(crate) version: Option<String>,
    pub(crate) download_bytes: Option<u64>,
    pub(crate) cause: Option<String>,
}

impl Standing {
    /// A run would use it as it stands: not `installable`, which first
    /// downloads, and not `missing`.
    pub(crate) fn available(&self) -> bool {
        matches!(self.source, "override" | "served" | "managed")
    }

    fn missing(cause: impl Into<String>) -> Self {
        Self {
            source: "missing",
            version: None,
            download_bytes: None,
            cause: Some(cause.into()),
        }
    }

    fn of(source: &'static str, version: Option<String>) -> Self {
        Self {
            source,
            version,
            download_bytes: None,
            cause: None,
        }
    }
}

/// What every class is judged against, read once.
pub(crate) struct Inputs<'a> {
    pub(crate) manifest: &'a Manifest,
    pub(crate) overrides: &'a Overrides,
    pub(crate) relmap: Result<Option<served::Relmap>, Failure>,
    pub(crate) root: PathBuf,
    pub(crate) root_refused: Option<Failure>,
}

impl<'a> Inputs<'a> {
    /// A malformed root override is usage, as for every browsers verb.
    pub(crate) fn read(manifest: &'a Manifest, overrides: &'a Overrides) -> Result<Self, Failure> {
        let root = root::install_root()?;
        let root_refused = root::refuse_shared(&root).err();
        Ok(Self {
            manifest,
            overrides,
            relmap: served::locate(),
            root,
            root_refused,
        })
    }
}

/// The whole object, computed without a lock, a launch or the network.
pub(crate) fn compute(manifest: &Manifest, overrides: &Overrides) -> Result<Found, Failure> {
    let inputs = Inputs::read(manifest, overrides)?;
    // Each class asks relmap once, side by side, so the verb waits for
    // one answer. The other engines are listed from managed installs
    // alone and never ask relmap: they are not advertised by default,
    // and every question to relmap costs the verb its answer time.
    let (light, full) = std::thread::scope(|scope| {
        let shared = &inputs;
        let light = scope.spawn(move || standing(Class::Light, Kind::Lightpanda, shared));
        let full = standing(Class::Full, Kind::Chromium, shared);
        (
            light
                .join()
                .unwrap_or_else(|_| Standing::missing("internal panic")),
            full,
        )
    });
    let others: Vec<(Kind, Standing)> = [Kind::Firefox, Kind::Webkit]
        .into_iter()
        .filter_map(|kind| match managed(kind, &inputs) {
            Ok(Some(version)) => Some((kind, Standing::of("managed", Some(version)))),
            _ => None,
        })
        .collect();
    let lease = lease();
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let mut lines = vec![format!(
        "capabilities schema {SCHEMA}, webprobe {}, {platform}",
        env!("CARGO_PKG_VERSION")
    )];
    lines.push(lease.line);
    lines.push(class_line("light", "lightpanda", &light));
    lines.push(class_line("full", "chromium", &full));
    for (kind, standing) in &others {
        lines.push(class_line("full (other engine)", kind.spelling(), standing));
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
            "schema_digest".to_owned(),
            Value::str(crate::session::schema_digest()),
        ),
        ("platform".to_owned(), Value::str(platform)),
        ("lease".to_owned(), lease.value),
        (
            "classes".to_owned(),
            Value::Map(vec![
                (
                    "light".to_owned(),
                    class_value(&light, "lightpanda", None, None),
                ),
                (
                    "full".to_owned(),
                    class_value(
                        &full,
                        "chromium",
                        Some("full"),
                        Some(Value::List(
                            others
                                .iter()
                                .map(|(kind, standing)| other_value(*kind, standing))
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

fn class_value(
    standing: &Standing,
    engine: &str,
    variant: Option<&str>,
    others: Option<Value>,
) -> Value {
    // An override carries no variant: the file's name is all it has.
    let variant = if standing.source == "override" {
        None
    } else {
        variant
    };
    let mut fields = vec![
        ("available".to_owned(), Value::Bool(standing.available())),
        ("source".to_owned(), Value::str(standing.source)),
        ("engine".to_owned(), Value::str(engine)),
        (
            "version".to_owned(),
            Value::opt_str(standing.version.as_deref()),
        ),
        ("variant".to_owned(), Value::opt_str(variant)),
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

fn other_value(kind: Kind, standing: &Standing) -> Value {
    Value::Map(vec![
        ("engine".to_owned(), Value::str(kind.spelling())),
        (
            "version".to_owned(),
            Value::opt_str(standing.version.as_deref()),
        ),
        ("source".to_owned(), Value::str(standing.source)),
        ("available".to_owned(), Value::Bool(standing.available())),
    ])
}

fn class_line(class: &str, engine: &str, standing: &Standing) -> String {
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
    // Only the class's default build takes an override; an engine
    // resolves its own kind and nothing else.
    if matches!(kind, Kind::Chromium | Kind::Lightpanda)
        && let Some((given, _)) = resolve::given(class, inputs.overrides)
    {
        return match override_usable(class, &given) {
            Ok(()) => Standing::of("override", None),
            Err(failure) => Standing::missing(failure.message),
        };
    }
    let relmap = match &inputs.relmap {
        Err(failure) => return Standing::missing(failure.message.clone()),
        Ok(relmap) => relmap.as_ref(),
    };
    if let Some(relmap) = relmap {
        match served::serves(kind) {
            Err(failure) => return Standing::missing(failure.message),
            Ok(false) => {}
            Ok(true) => return from_relmap(class, kind, relmap, inputs.manifest),
        }
    }
    match managed(kind, inputs) {
        Ok(Some(version)) => Standing::of("managed", Some(version)),
        Ok(None) => Standing::missing(absent(class, kind, relmap.is_none(), &inputs.root)),
        Err(cause) => Standing::missing(cause),
    }
}

/// What relmap answers under `--no-install`: served, installable, or
/// its refusal, which a run would stop on.
fn from_relmap(class: Class, kind: Kind, relmap: &served::Relmap, manifest: &Manifest) -> Standing {
    match served::ask(relmap, kind, true) {
        Ok(found) => {
            if info::is_executable(&found.binary) {
                Standing::of("served", Some(found.version))
            } else {
                Standing::missing(format!(
                    "{}: the served {} is missing or not executable",
                    missing_code(class).spelling(),
                    found.binary.display()
                ))
            }
        }
        Err(Unserved::Installable(_)) => {
            let (version, bytes) = pinned(manifest, kind).unzip();
            Standing {
                source: "installable",
                version,
                download_bytes: bytes,
                cause: None,
            }
        }
        Err(Unserved::Refused(failure)) => Standing::missing(failure.message),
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
    if let Some(refused) = &inputs.root_refused {
        return Err(refused.message.clone());
    }
    let kind_dir = inputs.root.join(kind.spelling());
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
    use webprobe_lease::{Hierarchy, ProcRoots, Source};

    let roots = ProcRoots::host();
    let cgroup = match roots.hierarchy() {
        Hierarchy::Legacy => "v1",
        _ => "v2",
    };
    let refused = |why: String| Lease {
        line: format!("lease unsupported (cgroup {cgroup}): {why}"),
        value: Value::Map(vec![
            ("supported".to_owned(), Value::Bool(false)),
            ("cgroup".to_owned(), Value::str(cgroup)),
            ("budget".to_owned(), Value::Null),
            ("remedy".to_owned(), Value::str(why)),
        ]),
    };
    if let Err(error) = webprobe_lease::delegation(&roots) {
        return refused(error.to_string());
    }
    match webprobe_lease::probe_host(&Source::host()) {
        Err(error) => refused(error.to_string()),
        Ok(probe) => {
            let budget = probe.admission.budget;
            let mem_mib = (budget.memory_bytes >> 20) as i64;
            let millicores = budget.millicores as i64;
            Lease {
                line: format!(
                    "lease supported (cgroup {cgroup}), budget {mem_mib} MiB and {millicores} mc"
                ),
                value: Value::Map(vec![
                    ("supported".to_owned(), Value::Bool(true)),
                    ("cgroup".to_owned(), Value::str(cgroup)),
                    (
                        "budget".to_owned(),
                        Value::Map(vec![
                            ("mem_mib".to_owned(), Value::int(mem_mib)),
                            ("millicores".to_owned(), Value::int(millicores)),
                        ]),
                    ),
                    ("remedy".to_owned(), Value::Null),
                ]),
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn lease() -> Lease {
    let why = "the lease is Linux-only: no darwin release exists and the memory guard has no \
               darwin source; run webprobe on a Linux host with cgroup delegation"
        .to_owned();
    Lease {
        line: format!("lease unsupported: {why}"),
        value: Value::Map(vec![
            ("supported".to_owned(), Value::Bool(false)),
            ("cgroup".to_owned(), Value::Null),
            ("budget".to_owned(), Value::Null),
            ("remedy".to_owned(), Value::str(why)),
        ]),
    }
}
