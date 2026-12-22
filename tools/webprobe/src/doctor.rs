//! `webprobe doctor`: read-only checks of what a run depends on. Every
//! check is printed with an outcome; any `fail` exits 4. Nothing is
//! created, written, deleted or locked, except under `--launch`, which
//! leases like any launching verb. relmap, when found, is asked with
//! `--no-install`, so it downloads nothing.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use clap::Args;
use webprobe_lease::Class;
use webprobe_report::{Code, Exit, Format, Value, VerdictRecord};

use crate::Failure;
use crate::browsers::info::Info;
use crate::browsers::resolve::{self, Overrides};
use crate::browsers::served::{self, Unserved};
use crate::browsers::{self, CFT_LINUX_POLICY, CURRENT, GOOGLE_LINUX_POLICY, probe, realize, root};
use crate::interrupt::{self, Shared};
use crate::manifest::{Kind, Manifest, Os};
use crate::prune::{self, contain, log};

/// The shipped client-certificate behaviour, stated as it is.
const CLIENT_CERT: &str = "client-cert on class full realizes a per-run policy as root: the \
                           browser enters a private mount namespace and reads the per-run policy \
                           over the install's recorded path; a caller that is not root refuses \
                           with policy-write-refused";

#[derive(Args)]
pub(crate) struct DoctorArgs {
    /// Check this chromium override as `run --browser-path` would.
    /// Defaults to `WEBPROBE_BROWSER_PATH`
    #[arg(long, value_name = "PATH")]
    browser_path: Option<PathBuf>,
    /// Check this lightpanda override as `run --light-binary` would.
    /// Defaults to `WEBPROBE_LIGHT_BINARY`
    #[arg(long, value_name = "PATH")]
    light_binary: Option<PathBuf>,
    /// Check installs against this manifest instead of the one built
    /// into webprobe; local `file://` pins only, and only with
    /// WEBPROBE_BROWSERS_HOME set
    #[arg(long, value_name = "PATH")]
    manifest_file: Option<PathBuf>,
    /// Also run each current build's version probe under a lease; off by
    /// default, so a plain doctor never queues
    #[arg(long)]
    launch: bool,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    Fail,
    /// A declared limitation of the shipped behaviour, never a pass in
    /// disguise: reserved for the client-certificate refusal.
    Limited,
}

impl Outcome {
    fn spelling(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Fail => "fail",
            Outcome::Limited => "limited",
        }
    }
}

struct Check {
    name: String,
    outcome: Outcome,
    code: Option<&'static str>,
    reason: String,
}

impl Check {
    fn ok(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            outcome: Outcome::Ok,
            code: None,
            reason: reason.into(),
        }
    }

    fn fail(
        name: impl Into<String>,
        code: Option<&'static str>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            outcome: Outcome::Fail,
            code,
            reason: reason.into(),
        }
    }

    /// A failure as a check: its code, and its message without the
    /// code prefix.
    fn failed(name: impl Into<String>, failure: &Failure) -> Self {
        let code = failure.code.map(Code::spelling);
        let reason = match code {
            Some(code) => failure
                .message
                .strip_prefix(&format!("{code}: "))
                .unwrap_or(&failure.message)
                .to_owned(),
            None => failure.message.clone(),
        };
        Self::fail(name, code, reason)
    }

    fn value(&self) -> Value {
        Value::Map(vec![
            ("name".to_owned(), Value::str(&self.name)),
            ("outcome".to_owned(), Value::str(self.outcome.spelling())),
            ("code".to_owned(), Value::opt_str(self.code)),
            ("reason".to_owned(), Value::str(&self.reason)),
        ])
    }

    fn line(&self) -> String {
        match self.code {
            Some(code) => format!(
                "{} {} {code}: {}",
                self.outcome.spelling(),
                self.name,
                self.reason
            ),
            None => format!("{} {}: {}", self.outcome.spelling(), self.name, self.reason),
        }
    }
}

pub(crate) fn doctor(args: DoctorArgs, shared: &Shared) -> Exit {
    let mut emitter = prune::terminal(args.format);
    let outcome = checked(&args, shared, &mut emitter);
    let mut said = Vec::new();
    let outcome = outcome.map(|(checks, capabilities)| {
        for check in checks.iter().filter(|check| check.outcome == Outcome::Fail) {
            said.push(match check.code {
                Some(code) => format!("{code}: {}: {}", check.name, check.reason),
                None => format!("{}: {}", check.name, check.reason),
            });
        }
        crate::Vetted {
            events: Vec::new(),
            verdict: verdict(&checks)
                .with_field("capabilities", capabilities)
                .with_field("verb", Value::str("doctor")),
        }
    });
    let (events, mut more) = crate::decide(outcome, shared);
    said.append(&mut more);
    for message in said.drain(..) {
        eprintln!("webprobe: {message}");
    }
    crate::deliver(emitter, events, said, shared)
}

/// Every check, in a fixed order. Only a usage error stops the run
/// before the checks; every other condition is a check of its own.
fn checked(
    args: &DoctorArgs,
    shared: &Shared,
    emitter: &mut crate::Terminal,
) -> Result<(Vec<Check>, Value), Failure> {
    let manifest = browsers::manifest_from(args.manifest_file.as_deref())?;
    // The flags, and what the environment gives a run beside them.
    let overrides =
        crate::capabilities::env_overrides(args.browser_path.clone(), args.light_binary.clone())?;
    let mut checks = vec![path_check()];
    // What stands in for each class's managed install: a usable
    // override, else a build relmap serves or would install.
    let mut instead: [Option<&'static str>; 2] = [None; 2];
    let mut given = [false; 2];
    for (slot, class) in [Class::Full, Class::Light].into_iter().enumerate() {
        if let Some(check) = override_check(class, &overrides) {
            given[slot] = true;
            if check.outcome == Outcome::Ok {
                instead[slot] = Some("the given override");
            }
            checks.push(check);
        }
    }
    let (check, relmap) = relmap_check();
    checks.push(check);
    if let Some(relmap) = &relmap {
        for (slot, class) in [Class::Full, Class::Light].into_iter().enumerate() {
            let check = served_check(class, relmap, given[slot]);
            if check.outcome == Outcome::Ok && !given[slot] {
                instead[slot] = Some("the build relmap serves");
            }
            checks.push(check);
        }
    }
    let mut currents = Vec::new();
    // A malformed root override is usage, as for every browsers verb.
    if let Err(failure) = root::install_root()
        && failure.exit == Exit::Usage
    {
        return Err(failure);
    }
    match install_root() {
        Err(check) => checks.push(check),
        Ok((check, root_real)) => {
            checks.push(check);
            for kind in Kind::ALL {
                let overridden = match kind {
                    Kind::Chromium => instead[0],
                    Kind::Lightpanda => instead[1],
                    // An override never substitutes for the variant or
                    // an engine: a run that selects the shell or an
                    // engine resolves that kind and nothing else.
                    _ => None,
                };
                let found = kind_checks(root_real.as_deref(), kind, &manifest, overridden);
                checks.extend(found.checks);
                currents.extend(found.current);
            }
        }
    }
    checks.push(client_cert_check());
    checks.push(ledger_check());
    checks.extend(reconcile_checks());
    checks.push(runs_root_check());
    if args.launch {
        for current in &currents {
            checks.push(launch_check(current, shared, emitter));
        }
    }
    // The object `webprobe capabilities` prints, by the same function.
    // It fails only for usage, which was returned above, so no trouble
    // with the install root costs the checks.
    let capabilities = crate::capabilities::compute(&manifest, &overrides)?.value;
    Ok((checks, capabilities))
}

fn verdict(checks: &[Check]) -> VerdictRecord {
    let count = |outcome| checks.iter().filter(|c| c.outcome == outcome).count();
    let failed = count(Outcome::Fail);
    let exit = if failed == 0 { Exit::Pass } else { Exit::Infra };
    let mut record = VerdictRecord::new(exit)
        .with_reason(format!(
            "{} checks: {} ok, {} limited, {failed} fail",
            checks.len(),
            count(Outcome::Ok),
            count(Outcome::Limited)
        ))
        .with_field(
            "checks",
            Value::List(checks.iter().map(Check::value).collect()),
        );
    if let Some(code) = checks
        .iter()
        .find(|c| c.outcome == Outcome::Fail)
        .and_then(|c| c.code)
    {
        record = record.with_field("code", Value::str(code));
    }
    for check in checks {
        record = record.with_line(check.line());
    }
    record
}

/// PATH is never a browser source. A `lightpanda` found on it is named
/// so a caller sees why it is not used; it is never executed.
fn path_check() -> Check {
    let mut seen = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("lightpanda");
            if fs::symlink_metadata(&candidate).is_ok() && !seen.contains(&candidate) {
                seen.push(candidate);
            }
        }
    }
    let mut reason = "PATH is never consulted for a browser binary".to_owned();
    for found in &seen {
        reason.push_str(&format!(
            "; a lightpanda on PATH at {} is ignored and was not executed",
            found.display()
        ));
    }
    Check::ok("path", reason)
}

/// An override, judged by the resolver `run` uses.
fn override_check(class: Class, overrides: &Overrides) -> Option<Check> {
    let (given, from) = resolve::given(class, overrides)?;
    let name = match class {
        Class::Light => "override:light",
        _ => "override:full",
    };
    Some(match resolve::overridden(class, &given) {
        Ok(resolved) => Check::ok(
            name,
            format!(
                "{from} {} resolves to {} with sha256 {}",
                given.display(),
                resolved.path.display(),
                resolved.sha256
            ),
        ),
        Err(failure) => Check::failed(name, &failure),
    })
}

/// Whether a run would ask relmap, and which: `RELMAP_BIN`, else
/// `relmap` on `PATH`. A `RELMAP_BIN` naming nothing usable fails, as
/// a run refuses it.
fn relmap_check() -> (Check, Option<served::Relmap>) {
    const NAME: &str = "relmap";
    match served::locate() {
        Ok(Some(relmap)) => (
            Check::ok(
                NAME,
                format!(
                    "{} names {}; a run with no override asks it for the build before the \
                     managed install",
                    relmap.from,
                    relmap.path.display()
                ),
            ),
            Some(relmap),
        ),
        Ok(None) => (
            Check::ok(
                NAME,
                format!(
                    "not found ({} unset, no relmap on PATH); a run with no override uses the \
                     managed install",
                    served::RELMAP_BIN_ENV
                ),
            ),
            None,
        ),
        Err(failure) => (Check::failed(NAME, &failure), None),
    }
}

/// What relmap answers for a class's build, asked as a run asks but
/// with `--no-install`, so doctor downloads nothing: served and still
/// hashing as relmap recorded, or installable (a run installs it), or
/// relmap's refusal, which a run would stop on.
fn served_check(class: Class, relmap: &served::Relmap, overridden: bool) -> Check {
    let (name, kind) = match class {
        Class::Light => ("served:light", Kind::Lightpanda),
        _ => ("served:full", Kind::Chromium),
    };
    let request = served::request(kind);
    if overridden {
        return Check::ok(
            name,
            format!("{request} not asked: an override is given, and a run uses it"),
        );
    }
    match served::serves(kind) {
        Ok(true) => {}
        Ok(false) => {
            return Check::ok(
                name,
                format!(
                    "the carried library serves no {} executable on this platform; a run uses \
                     the managed install",
                    kind.spelling()
                ),
            );
        }
        Err(failure) => return Check::failed(name, &failure),
    }
    let missing = match class {
        Class::Light => Code::LightpandaMissing,
        _ => Code::BrowserInstallMissing,
    };
    match served::ask(relmap, kind, true) {
        Ok(found) => match served::checked(&found, missing) {
            Ok((path, sha256)) => Check::ok(
                name,
                format!(
                    "{request} {} is served at {} with sha256 {sha256}, the download pinned for \
                     this platform; a run uses it",
                    found.version,
                    path.display()
                ),
            ),
            Err(failure) => Check::failed(name, &failure),
        },
        Err(Unserved::Installable(cause)) => Check::ok(
            name,
            format!("{request} is installable ({cause}); a run has relmap install it first"),
        ),
        Err(Unserved::Refused(failure)) => Check::failed(name, &failure),
    }
}

/// The install root and its realpath, `None` when nothing is there yet.
fn install_root() -> Result<(Check, Option<PathBuf>), Check> {
    const NAME: &str = "install-root";
    let root = root::install_root().map_err(|failure| Check::failed(NAME, &failure))?;
    root::refuse_shared(&root).map_err(|failure| Check::failed(NAME, &failure))?;
    let real = contain::real_dir(&root).map_err(|failure| Check::failed(NAME, &failure))?;
    let check = match &real {
        Some(real) => Check::ok(
            NAME,
            format!(
                "{} resolves to {}, outside every shared browser cache",
                root.display(),
                real.display()
            ),
        ),
        None => Check::ok(
            NAME,
            format!(
                "{} does not exist yet; nothing is installed, and it lies outside every shared \
                 browser cache",
                root.display()
            ),
        ),
    };
    Ok((check, real))
}

/// A verified `current` build that `--launch` may probe.
struct Current {
    kind: Kind,
    version: String,
    sha256: String,
    label: String,
}

struct KindChecks {
    checks: Vec<Check>,
    current: Option<Current>,
}

/// One kind: each version, its policy state for chromium, and
/// `current`.
fn kind_checks(
    root_real: Option<&Path>,
    kind: Kind,
    manifest: &Manifest,
    overridden: Option<&'static str>,
) -> KindChecks {
    let current_name = format!("current:{}", kind.spelling());
    let absent = || KindChecks {
        checks: vec![absent_check(kind, overridden)],
        current: None,
    };
    let Some(root_real) = root_real else {
        return absent();
    };
    let name = std::ffi::OsStr::new(kind.spelling());
    match fs::symlink_metadata(root_real.join(name)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return absent();
        }
        Err(error) => {
            return KindChecks {
                checks: vec![Check::fail(
                    &current_name,
                    None,
                    format!("{}: {error}", root_real.join(name).display()),
                )],
                current: None,
            };
        }
        Ok(_) => {}
    }
    let kind_dir = match contain::contained(root_real, name) {
        Ok(path) if path.is_dir() => path,
        Ok(path) => {
            return KindChecks {
                checks: vec![Check::fail(
                    &current_name,
                    Some(Code::BrowserInstallUnverifiable.spelling()),
                    format!("{} is not a directory", path.display()),
                )],
                current: None,
            };
        }
        Err(why) => {
            return KindChecks {
                checks: vec![Check::fail(
                    &current_name,
                    Some(Code::BrowserInstallUnverifiable.spelling()),
                    why,
                )],
                current: None,
            };
        }
    };
    let mut names = Vec::new();
    let mut has_current = false;
    let mut checks = Vec::new();
    match fs::read_dir(&kind_dir) {
        Ok(entries) => {
            for item in entries {
                match item {
                    Ok(item) => {
                        let entry = item.file_name();
                        let bytes = entry.as_bytes();
                        if bytes == CURRENT.as_bytes() {
                            has_current = true;
                        } else if !bytes.starts_with(b".")
                            && !bytes.ends_with(resolve::INUSE_SUFFIX.as_bytes())
                        {
                            names.push(entry);
                        }
                    }
                    Err(error) => {
                        checks.push(Check::fail(
                            &current_name,
                            None,
                            format!("{}: {error}", kind_dir.display()),
                        ));
                        return KindChecks {
                            checks,
                            current: None,
                        };
                    }
                }
            }
        }
        Err(error) => {
            checks.push(Check::fail(
                &current_name,
                None,
                format!("{}: {error}", kind_dir.display()),
            ));
            return KindChecks {
                checks,
                current: None,
            };
        }
    }
    names.sort();
    let mut verified: Vec<(String, Info)> = Vec::new();
    let mut failed: Vec<(String, Option<&'static str>)> = Vec::new();
    for entry in &names {
        let version = String::from_utf8_lossy(entry.as_bytes()).into_owned();
        let check_name = format!("install:{}/{version}", kind.spelling());
        let dir = match contain::contained(&kind_dir, entry) {
            Ok(dir) => dir,
            Err(why) => {
                let code = Some(Code::BrowserInstallUnverifiable.spelling());
                checks.push(Check::fail(check_name, code, why));
                failed.push((version, code));
                continue;
            }
        };
        let read = match install_check(kind, &version, &dir, manifest) {
            Ok(info) => {
                checks.push(Check::ok(
                    &check_name,
                    format!(
                        "verified: {} hashes as recorded ({}), the artifact is pinned, branding \
                         {} and policy path {} are recognised",
                        dir.join(&info.binary).display(),
                        info.binary_sha256,
                        info.branding.as_deref().unwrap_or("none"),
                        info.policy_path.as_deref().unwrap_or("none")
                    ),
                ));
                verified.push((version.clone(), info.clone()));
                Some(info)
            }
            Err(failure) => {
                let check = Check::failed(&check_name, &failure);
                failed.push((version.clone(), check.code));
                checks.push(check);
                Info::read(&dir).ok()
            }
        };
        if matches!(kind, Kind::Chromium | Kind::HeadlessShell) && dir.is_dir() {
            checks.extend(policy_checks(kind, &version, &dir, read.as_ref()));
        }
    }
    let (check, current) = current_check(
        kind,
        &kind_dir,
        has_current,
        &names,
        &verified,
        &failed,
        overridden,
    );
    checks.push(check);
    KindChecks { checks, current }
}

/// A kind with nothing installed. Both classes resolve their managed
/// install by default, so an absent one stops that class's runs when
/// no override is given; the shell variant is flag-selected only, so
/// its absence is expected.
fn absent_check(kind: Kind, overridden: Option<&'static str>) -> Check {
    let name = format!("current:{}", kind.spelling());
    let why = format!("absent: no {} is installed", kind.spelling());
    if let Some(instead) = overridden {
        return Check::ok(name, format!("{why}; {instead} is used instead"));
    }
    match kind {
        Kind::HeadlessShell => Check::ok(
            name,
            format!(
                "{why}; runs select it only through --variant headless-shell or {}, never \
                 automatically",
                resolve::VARIANT_ENV
            ),
        ),
        Kind::Firefox | Kind::Webkit => Check::ok(
            name,
            format!(
                "{why}; runs select it only through --engine {} or {}, never automatically",
                kind.spelling(),
                resolve::ENGINE_ENV
            ),
        ),
        Kind::Lightpanda => Check::fail(
            name,
            Some(Code::LightpandaMissing.spelling()),
            format!(
                "{why} and no override is given, so `run` on class light would stop; install one \
                 with `webprobe browsers install --lightpanda` or pass --light-binary"
            ),
        ),
        Kind::Chromium => Check::fail(
            name,
            Some(Code::BrowserInstallMissing.spelling()),
            format!(
                "{why} and no override is given, so `run` on class full would stop; install one \
                 with `webprobe browsers install` or pass --browser-path"
            ),
        ),
    }
}

fn missing_code(kind: Kind) -> Code {
    match kind {
        Kind::Lightpanda => Code::LightpandaMissing,
        Kind::Chromium | Kind::HeadlessShell | Kind::Firefox | Kind::Webkit => {
            Code::BrowserInstallMissing
        }
    }
}

/// One installed version: a complete record naming this directory, the
/// manifest's pin for the host, a recognised branding and policy path,
/// and the binary checks a launch makes.
fn install_check(
    kind: Kind,
    version: &str,
    dir: &Path,
    manifest: &Manifest,
) -> Result<Info, Failure> {
    install_record(kind, version, dir, manifest)?;
    resolve::checked(kind, version, dir, missing_code(kind)).map(|checked| checked.info)
}

/// The part of `install_check` that reads no binary: the record names
/// this directory and the manifest's pin for the host, and its branding
/// and policy path are ones an install records. `capabilities` stops
/// here, since hashing a browser binary is no cheap read.
pub(crate) fn install_record(
    kind: Kind,
    version: &str,
    dir: &Path,
    manifest: &Manifest,
) -> Result<Info, Failure> {
    if !fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
        return Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let info = Info::read(dir)?;
    if info.kind != kind.spelling() || info.version != version {
        return Err(Failure::coded(
            Code::BrowserChecksumMismatch,
            format!(
                "{}: the record names {} {}",
                dir.display(),
                info.kind,
                info.version
            ),
        ));
    }
    let (os, arch) = browsers::host_platform()?;
    let pin = manifest.entries().iter().find(|entry| {
        entry.kind() == kind
            && entry.version() == version
            && entry.os() == os
            && entry.arch() == arch
    });
    match pin {
        Some(pin) if pin.sha256() == info.sha256 && pin.size() == info.size => {}
        Some(pin) => {
            return Err(Failure::coded(
                Code::BrowserChecksumMismatch,
                format!(
                    "{}: the record names an artifact of {} bytes with sha256 {}; the manifest \
                     pins {} bytes with sha256 {}",
                    dir.display(),
                    info.size,
                    info.sha256,
                    pin.size(),
                    pin.sha256()
                ),
            ));
        }
        None => {
            return Err(Failure::coded(
                Code::BrowserChecksumMismatch,
                format!(
                    "{}: the manifest pins no {} {version} for {}-{}",
                    dir.display(),
                    kind.spelling(),
                    os.spelling(),
                    arch.spelling()
                ),
            ));
        }
    }
    let recognised = match kind {
        Kind::Chromium | Kind::HeadlessShell => {
            os == Os::Linux
                && info.branding.as_deref() == Some("google")
                && matches!(
                    info.policy_path.as_deref(),
                    Some(GOOGLE_LINUX_POLICY) | Some(CFT_LINUX_POLICY)
                )
        }
        Kind::Lightpanda | Kind::Firefox | Kind::Webkit => {
            info.branding.is_none() && info.policy_path.is_none()
        }
    };
    if !recognised {
        return Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!(
                "{}: branding {} with policy path {} is not one an install records",
                dir.display(),
                info.branding.as_deref().unwrap_or("none"),
                info.policy_path.as_deref().unwrap_or("none")
            ),
        ));
    }
    Ok(info)
}

/// `current` must name a version that verified. A kind with versions
/// and no `current`, or with a `current` and no versions, cannot say
/// which build is in service.
fn current_check(
    kind: Kind,
    kind_dir: &Path,
    has_current: bool,
    names: &[std::ffi::OsString],
    verified: &[(String, Info)],
    failed: &[(String, Option<&'static str>)],
    overridden: Option<&'static str>,
) -> (Check, Option<Current>) {
    let name = format!("current:{}", kind.spelling());
    let missing = Some(missing_code(kind).spelling());
    let link = kind_dir.join(CURRENT);
    if !has_current {
        if names.is_empty() {
            return (absent_check(kind, overridden), None);
        }
        return (
            Check::fail(
                name,
                missing,
                format!(
                    "{} holds versions but no `{CURRENT}`, so none is in service",
                    kind_dir.display()
                ),
            ),
            None,
        );
    }
    match fs::symlink_metadata(&link) {
        Ok(meta) if meta.file_type().is_symlink() => {}
        Ok(_) => {
            return (
                Check::fail(
                    name,
                    Some(Code::BrowserInstallUnverifiable.spelling()),
                    format!("{} is not a symlink", link.display()),
                ),
                None,
            );
        }
        Err(error) => {
            return (
                Check::fail(name, None, format!("{}: {error}", link.display())),
                None,
            );
        }
    }
    let target = match fs::read_link(&link) {
        Ok(target) => target,
        Err(error) => {
            return (
                Check::fail(name, None, format!("{}: {error}", link.display())),
                None,
            );
        }
    };
    let plain = target
        .to_str()
        .filter(|t| !t.is_empty() && !t.contains('/') && !t.starts_with('.'));
    let Some(version) = plain else {
        return (
            Check::fail(
                name,
                missing,
                format!(
                    "{} points at `{}`, which is no version inside the install root",
                    link.display(),
                    target.display()
                ),
            ),
            None,
        );
    };
    if let Some((_, info)) = verified.iter().find(|(v, _)| v == version) {
        let label = format!("{} {version}", kind.spelling());
        return (
            Check::ok(name, format!("points at {version}, which verified")),
            Some(Current {
                kind,
                version: version.to_owned(),
                sha256: info.sha256.clone(),
                label,
            }),
        );
    }
    if let Some((_, code)) = failed.iter().find(|(v, _)| v == version) {
        return (
            Check::fail(
                name,
                code.or(missing),
                format!("points at {version}, which does not verify"),
            ),
            None,
        );
    }
    (
        Check::fail(
            name,
            missing,
            format!(
                "{} points at `{version}`, which is no installed version",
                link.display()
            ),
        ),
        None,
    )
}

/// One chromium-kind version's policy state: the client-certificate
/// lock, leftover per-run policy directories, and where policy is read.
fn policy_checks(kind: Kind, version: &str, dir: &Path, info: Option<&Info>) -> Vec<Check> {
    let kind = kind.spelling();
    let mut checks = vec![mtls_check(kind, version, dir)];
    let runs = dir.join(realize::RUNS);
    let debris = format!("policy-runs:{kind}/{version}");
    checks.push(match fs::symlink_metadata(&runs) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Check::ok(debris, "no per-run policy directory is left behind")
        }
        Err(error) => Check::fail(debris, None, format!("{}: {error}", runs.display())),
        Ok(_) => {
            let left: Vec<String> = fs::read_dir(&runs)
                .map(|entries| {
                    let mut names: Vec<String> = entries
                        .filter_map(Result::ok)
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect();
                    names.sort();
                    names
                })
                .unwrap_or_default();
            Check::fail(
                debris,
                None,
                format!(
                    "{} is left behind ({}); a client-certificate run removes its own, so a \
                     run was cut short",
                    runs.display(),
                    if left.is_empty() {
                        "empty or not a directory".to_owned()
                    } else {
                        left.join(", ")
                    }
                ),
            )
        }
    });
    if let Some(info) = info {
        let recorded = info.policy_path.as_deref().unwrap_or("none");
        let read = if info.platform.starts_with("linux-")
            && info.probe_output.starts_with("Google Chrome for Testing ")
        {
            CFT_LINUX_POLICY
        } else {
            recorded
        };
        let mut reason = format!("the browser reads managed policy from {read}");
        if read != recorded {
            reason.push_str(&format!(
                "; the install records {recorded}, which this build does not read; nothing is \
                 written to either"
            ));
        }
        checks.push(Check::ok(format!("policy-path:{kind}/{version}"), reason));
    }
    checks
}

/// The client-certificate lock, read from the kernel's lock table: the
/// lock is never taken, so a concurrent run never sees doctor hold it.
fn mtls_check(kind: &str, version: &str, dir: &Path) -> Check {
    let name = format!("mtls-lock:{kind}/{version}");
    let path = dir.join(realize::LOCK);
    let meta = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Check::ok(
                name,
                "absent: no client-certificate run has used this install",
            );
        }
        Err(error) => return Check::fail(name, None, format!("{}: {error}", path.display())),
        Ok(meta) => meta,
    };
    if !meta.file_type().is_file() {
        return Check::fail(
            name,
            Some(Code::PolicyWriteRefused.spelling()),
            format!(
                "{} is not a regular file, so a client-certificate run would refuse",
                path.display()
            ),
        );
    }
    match held_in(&meta) {
        Ok(None) => Check::ok(name, format!("{} is free", path.display())),
        Ok(Some(pid)) => Check::ok(
            name,
            format!(
                "{} is held by process {pid}, a client-certificate run in progress",
                path.display()
            ),
        ),
        Err(why) => Check::fail(name, None, format!("{}: {why}", path.display())),
    }
}

/// The holder of a flock on the file `meta` describes, from
/// `/proc/locks`; `None` when nobody holds one.
fn held_in(meta: &fs::Metadata) -> Result<Option<String>, String> {
    let table = fs::read_to_string("/proc/locks").map_err(|error| {
        format!("the kernel lock table cannot be read, so its state is unknown: {error}")
    })?;
    let dev = meta.dev();
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    let ino = meta.ino();
    for line in table.lines() {
        let words: Vec<&str> = line.split_whitespace().filter(|w| *w != "->").collect();
        // `N: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<ino> <start> <end>`
        let [_, kind, _, _, pid, id, ..] = words.as_slice() else {
            continue;
        };
        if *kind != "FLOCK" {
            continue;
        }
        let mut parts = id.split(':');
        let (Some(maj), Some(min), Some(i)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let same = u32::from_str_radix(maj, 16).is_ok_and(|v| v == major)
            && u32::from_str_radix(min, 16).is_ok_and(|v| v == minor)
            && i.parse::<u64>().is_ok_and(|v| v == ino);
        if same {
            return Ok(Some((*pid).to_owned()));
        }
    }
    Ok(None)
}

/// The shipped client-certificate behaviour, and the host inputs the
/// policy-realization decision rests on.
fn client_cert_check() -> Check {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let user = user_name(uid);
    let ranges = |file: &str| match fs::read_to_string(file) {
        Ok(text) => {
            let mine: Vec<&str> = text
                .lines()
                .filter(|line| {
                    let owner = line.split(':').next().unwrap_or("");
                    owner == uid.to_string() || user.as_deref() == Some(owner)
                })
                .collect();
            if mine.is_empty() {
                format!("{file}: no entry")
            } else {
                format!("{file}: {}", mine.join(", "))
            }
        }
        Err(error) => format!("{file}: unreadable: {error}"),
    };
    Check {
        name: "client-cert".to_owned(),
        outcome: Outcome::Limited,
        code: None,
        reason: format!(
            "{CLIENT_CERT}; host: {}={}, {}, {}, uid {uid}{}",
            realize::USERNS_SYSCTL,
            realize::userns_setting(),
            ranges("/etc/subuid"),
            ranges("/etc/subgid"),
            user.map(|u| format!(" ({u})")).unwrap_or_default()
        ),
    }
}

fn user_name(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let id = fields.nth(1)?;
        (id == uid.to_string()).then(|| name.to_owned())
    })
}

/// The ledger a leasing verb would use, judged without creating it.
fn ledger_check() -> Check {
    const NAME: &str = "ledger";
    let source = if std::env::var_os(webprobe_lease::ENV_OVERRIDE).is_some() {
        webprobe_lease::ENV_OVERRIDE
    } else {
        "the default chain"
    };
    match webprobe_lease::inspect() {
        Ok(found) => Check::ok(
            NAME,
            format!(
                "run would use {} (from {source}), which {}; vet needs no ledger",
                found.root.display(),
                if found.present {
                    "is usable"
                } else {
                    "does not exist yet and can be created"
                }
            ),
        ),
        Err(error) => Check::fail(
            NAME,
            Some(error.code()),
            format!("{error} (from {source}); run would exit 4; vet needs no ledger"),
        ),
    }
}

/// The runs root's size and count against the soft ceiling; advisory
/// only, and nothing is deleted.
fn runs_root_check() -> Check {
    const NAME: &str = "runs-root";
    let trees = match contain::trees() {
        Ok(trees) => trees,
        Err(failure) => return Check::failed(NAME, &failure),
    };
    if let Err(why) = writable(&trees.runs) {
        return Check::fail(
            NAME,
            Some(Code::PersistenceFailed.spelling()),
            format!("no run can be kept: {why}"),
        );
    }
    let real = match contain::real_dir(&trees.runs) {
        Ok(Some(real)) => real,
        Ok(None) => {
            return Check::ok(
                NAME,
                format!(
                    "{} does not exist yet: 0 runs, 0 bytes",
                    trees.runs.display()
                ),
            );
        }
        Err(failure) => return Check::failed(NAME, &failure),
    };
    let entries = match fs::read_dir(&real) {
        Ok(entries) => entries,
        Err(error) => return Check::fail(NAME, None, format!("{}: {error}", real.display())),
    };
    let mut runs = 0usize;
    let mut total = 0u64;
    for item in entries {
        let path = match item {
            Ok(item) => item.path(),
            Err(error) => return Check::fail(NAME, None, format!("{}: {error}", real.display())),
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let file = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file());
        if file && name.starts_with(log::PREFIX) && name.ends_with(log::SUFFIX) {
            continue;
        }
        if file && trees.lock_in_runs && name == contain::LOCK_NAME {
            continue;
        }
        match contain::size(&path) {
            Ok(bytes) => total = total.saturating_add(bytes),
            Err(failure) => return Check::failed(NAME, &failure),
        }
        runs += 1;
    }
    let mut reason = format!("{} holds {runs} runs in {total} bytes", real.display());
    if total > prune::SOFT_CEILING_BYTES || runs > prune::SOFT_CEILING_RUNS {
        reason.push_str(&format!(
            "; advisory: above the soft ceiling of {} bytes or {} runs; `webprobe prune` plans \
             what may go, and nothing is removed here",
            prune::SOFT_CEILING_BYTES,
            prune::SOFT_CEILING_RUNS
        ));
    } else {
        reason.push_str(&format!(
            ", under the soft ceiling of {} bytes and {} runs",
            prune::SOFT_CEILING_BYTES,
            prune::SOFT_CEILING_RUNS
        ));
    }
    Check::ok(NAME, reason)
}

/// Whether a run could make its directory in `dir`, or make `dir`: asked
/// of the nearest directory there is, and nothing is written.
fn writable(dir: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let Some(there) = dir.ancestors().find(|dir| dir.exists()) else {
        return Err(format!("{}: no such directory", dir.display()));
    };
    let name = std::ffi::CString::new(there.as_os_str().as_bytes())
        .map_err(|_| format!("{}: not a path", there.display()))?;
    // SAFETY: the name is a terminated string that outlives the call.
    if unsafe { libc::access(name.as_ptr(), libc::W_OK | libc::X_OK) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    Err(format!("{}: {error}", there.display()))
}

/// The lease reconciliation section: browsers outside any live grant
/// or scope, per-user slice splits, and ignored learn files. Findings
/// are report-only; only an unreadable dependency fails.
fn reconcile_checks() -> Vec<Check> {
    vec![reconcile_browsers(), reconcile_slices(), reconcile_learn()]
}

/// The ledger opened read-only, with its survey, or the refusal that
/// stopped it.
fn surveyed() -> Result<Option<webprobe_lease::Survey>, webprobe_lease::Error> {
    let opened = webprobe_lease::open_present()?;
    match opened.ledger {
        None => Ok(None),
        Some(ledger) => {
            let survey = ledger.survey();
            Ok(Some(survey))
        }
    }
}

/// Managed-install browsers running outside every live grant scope.
/// Attribution is the executable's containment under the install root;
/// an unreadable `/proc/<pid>/exe` is counted, never covered.
fn reconcile_browsers() -> Check {
    const NAME: &str = "reconcile:browsers";
    let mut dead = Vec::new();
    let live: Vec<String> = match surveyed() {
        Err(e) => {
            return Check::fail(
                NAME,
                Some(e.code()),
                format!("{e}; the live grant scopes are unknown"),
            );
        }
        Ok(None) => Vec::new(),
        Ok(Some(survey)) => {
            if let Some(e) = survey.errors.first() {
                return Check::fail(
                    NAME,
                    Some(e.code()),
                    format!("the ledger does not read back: {e}"),
                );
            }
            let of_dead = survey
                .grants
                .iter()
                .filter(|g| g.liveness == webprobe_lease::Probed::Dead);
            dead.extend(of_dead.filter_map(|g| {
                let scope = g.record.cgroup_path.as_deref()?;
                Some((scope.trim_start_matches('/').to_owned(), g.record.id))
            }));
            survey
                .grants
                .iter()
                .filter(|g| g.liveness == webprobe_lease::Probed::Live)
                .filter_map(|g| g.record.cgroup_path.clone())
                .collect()
        }
    };
    let root_real = root::install_root()
        .ok()
        .and_then(|root| contain::real_dir(&root).ok().flatten());
    // A killed run's browser is still where its lease put it, whichever
    // build it is.
    let mut left = Vec::new();
    for (scope, id) in &dead {
        let pids: Vec<String> = processes_in(scope);
        if !pids.is_empty() {
            left.push(format!("run {id}: pid {}", pids.join(", ")));
        }
    }
    let killed = match left.len() {
        0 => String::new(),
        runs => format!(
            "{runs} run(s) that ended without closing their browser still have processes: {}; \
             the next run that asks for a lease ends them, nothing is stopped here; ",
            left.join("; ")
        ),
    };
    let Some(root_real) = root_real else {
        return Check::ok(
            NAME,
            format!(
                "{killed}the install root does not exist or is unusable, so no managed browser \
                 can be attributed; the install-root check reports why"
            ),
        );
    };
    let mut outside = Vec::new();
    let mut unattributed = 0usize;
    let entries = match fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(error) => {
            return Check::fail(NAME, None, format!("/proc: {error}"));
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid = name.to_string_lossy().into_owned();
        let mut exe = match fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(exe) => exe,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) =>
            {
                // Gone already, or owned by a user this one may not
                // inspect: counted, never guessed at.
                unattributed += usize::from(error.kind() == io::ErrorKind::PermissionDenied);
                continue;
            }
            Err(error) => {
                return Check::fail(NAME, None, format!("/proc/{pid}/exe: {error}"));
            }
        };
        if let Some(stripped) = exe
            .to_string_lossy()
            .strip_suffix(" (deleted)")
            .map(str::to_owned)
        {
            exe = PathBuf::from(stripped);
        }
        let resolved = match exe.canonicalize() {
            Ok(resolved) => resolved,
            Err(_) => continue,
        };
        if !resolved.starts_with(&root_real) {
            continue;
        }
        let recorded = pid.parse::<u32>().ok().and_then(|pid| {
            webprobe_lease::pid_cgroup(&webprobe_lease::ProcRoots::host(), pid).ok()
        });
        let rel = match recorded {
            Some(rel) => rel.trim_start_matches('/').to_owned(),
            None => {
                unattributed += 1;
                continue;
            }
        };
        let named = dead.iter().any(|(scope, _)| *scope == rel);
        if !named
            && !live
                .iter()
                .any(|scope| scope.trim_start_matches('/') == rel)
        {
            outside.push(format!("pid {pid} ({}) in /{rel}", resolved.display()));
        }
    }
    let coverage = if unattributed > 0 {
        format!(
            "; {unattributed} processes could not be attributed (an unreadable \
             /proc/<pid>/exe), so the audit covers what this user may see"
        )
    } else {
        String::new()
    };
    if outside.is_empty() {
        return Check::ok(
            NAME,
            format!(
                "{killed}no managed-install browser process runs outside a live grant scope{coverage}"
            ),
        );
    }
    Check::ok(
        NAME,
        format!(
            "{killed}{} managed-install browser process(es) run outside every live grant or scope: {}; \
             nothing is stopped — report only{coverage}",
            outside.len(),
            outside.join(", ")
        ),
    )
}

/// The processes in a lease's scope, by pid.
fn processes_in(scope: &str) -> Vec<String> {
    let mut pids: Vec<u32> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|pid| {
            webprobe_lease::pid_cgroup(&webprobe_lease::ProcRoots::host(), *pid)
                .is_ok_and(|rel| rel.trim_start_matches('/') == scope)
        })
        .collect();
    pids.sort_unstable();
    pids.iter().map(u32::to_string).collect()
}

/// Every `webprobe.slice` under the cgroup hierarchy. More than one is
/// the per-user split: kernel enforcement is per slice while admission
/// stays host-wide.
fn reconcile_slices() -> Check {
    const NAME: &str = "reconcile:slices";
    const DEPTH: usize = 12;
    const VISIT_CAP: usize = 8192;
    let roots = webprobe_lease::ProcRoots::host();
    let legacy = roots.hierarchy() == webprobe_lease::Hierarchy::Legacy;
    // A cgroup v1 slice has a copy per hierarchy; the `memory` one is
    // the one counted, and carries the memory limit.
    let root = if legacy {
        roots.cgroup_root().join("memory")
    } else {
        roots.cgroup_root().to_path_buf()
    };
    let mut found = Vec::new();
    let mut stack = vec![(root.clone(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        visited += 1;
        if visited > VISIT_CAP {
            return Check::fail(
                NAME,
                None,
                format!(
                    "the cgroup tree under {} holds more than {VISIT_CAP} cgroups; the walk \
                     stopped rather than under-report",
                    root.display()
                ),
            );
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                return Check::fail(NAME, None, format!("{}: {error}", dir.display()));
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if !is_dir {
                continue;
            }
            let name = entry.file_name();
            if name == webprobe_lease::SLICE {
                let limits = |file: &str| match fs::read_to_string(path.join(file)) {
                    Ok(text) => Ok(text.trim().to_owned()),
                    Err(error) => Err(format!("{}: {error}", path.join(file).display())),
                };
                if legacy {
                    match limits("memory.limit_in_bytes") {
                        Ok(memory) => found.push(format!(
                            "{} (cgroup v1, memory.limit_in_bytes {memory})",
                            path.display()
                        )),
                        Err(why) => return Check::fail(NAME, None, why),
                    }
                    continue;
                }
                let memory = match limits("memory.max") {
                    Ok(memory) => memory,
                    Err(why) => return Check::fail(NAME, None, why),
                };
                let cpu = match limits("cpu.max") {
                    Ok(cpu) => cpu,
                    Err(why) => return Check::fail(NAME, None, why),
                };
                found.push(format!(
                    "{} (memory.max {memory}, cpu.max {cpu})",
                    path.display()
                ));
            } else if depth < DEPTH {
                stack.push((path, depth + 1));
            }
        }
    }
    found.sort();
    match found.len() {
        0 => Check::ok(
            NAME,
            format!(
                "no {} exists under {} yet; the first leased run creates it",
                webprobe_lease::SLICE,
                root.display()
            ),
        ),
        1 => Check::ok(
            NAME,
            format!(
                "one {} hosts every grant scope: {}",
                webprobe_lease::SLICE,
                found[0]
            ),
        ),
        n => Check::ok(
            NAME,
            format!(
                "{n} {} instances split kernel enforcement per user while admission stays \
                 host-wide: {}; report only",
                webprobe_lease::SLICE,
                found.join(", ")
            ),
        ),
    }
}

/// Learn files that a run would ignore, with why. A learn file's own
/// invalidity is by-design non-blocking, so it is reported, never a
/// failure; only an unreadable ledger fails.
fn reconcile_learn() -> Check {
    const NAME: &str = "reconcile:learn";
    match surveyed() {
        Err(e) => Check::fail(
            NAME,
            Some(e.code()),
            format!("{e}; the learn files cannot be read"),
        ),
        Ok(None) => Check::ok(NAME, "no ledger exists yet, so there are no learn files"),
        Ok(Some(survey)) => {
            if let Some(e) = survey.errors.first() {
                return Check::fail(
                    NAME,
                    Some(e.code()),
                    format!("the ledger does not read back: {e}"),
                );
            }
            let ignored: Vec<String> = survey
                .learn
                .iter()
                .filter_map(|file| match &file.state {
                    webprobe_lease::LearnState::Ignored(why) => Some(format!(
                        "{} ({}: {})",
                        file.path.display(),
                        why.code,
                        why.why
                    )),
                    webprobe_lease::LearnState::Valid(_) => None,
                })
                .collect();
            if ignored.is_empty() {
                return Check::ok(
                    NAME,
                    format!(
                        "{} learn file(s), every one a valid record",
                        survey.learn.len()
                    ),
                );
            }
            Check::ok(
                NAME,
                format!(
                    "{} learn file(s); {} would be ignored and never used, left exactly as \
                     found: {}",
                    survey.learn.len(),
                    ignored.len(),
                    ignored.join(", ")
                ),
            )
        }
    }
}

/// The install-time version probe of one current build, under a class
/// grant. Resolution takes the version's in-use lock first, so no prune
/// removes it mid-probe.
fn launch_check(current: &Current, shared: &Shared, emitter: &mut crate::Terminal) -> Check {
    let name = format!("launch:{}/{}", current.kind.spelling(), current.version);
    let class = match current.kind {
        Kind::Lightpanda => Class::Light,
        _ => Class::Full,
    };
    let (resolved, _inuse) = match resolve::managed(class, current.kind) {
        Ok(found) => found,
        Err(failure) => return Check::failed(name, &failure),
    };
    if resolved.version() != Some(current.version.as_str()) {
        return Check::fail(
            name,
            Some(missing_code(current.kind).spelling()),
            format!(
                "current moved to {} while doctor ran; nothing is launched",
                resolved.version().unwrap_or("nothing")
            ),
        );
    }
    let staging = std::env::temp_dir().join(format!(
        "webprobe-doctor-{}-{}",
        std::process::id(),
        current.kind.spelling()
    ));
    interrupt::lock(shared).staged.push(staging.clone());
    if let Err(failure) = root::make_dirs(&staging) {
        interrupt::lock(shared).staged.retain(|dir| *dir != staging);
        return Check::failed(name, &failure);
    }
    let target = probe::Target {
        kind: current.kind,
        version: &current.version,
        sha256: &current.sha256,
        label: current.label.clone(),
        verb: "doctor",
    };
    let probed = probe::version(&target, &resolved.path, &staging, shared, emitter);
    let removed = fs::remove_dir_all(&staging);
    interrupt::lock(shared).staged.retain(|dir| *dir != staging);
    let check = match probed {
        Ok(probed) => Check::ok(
            name,
            format!("probe grant {}: {}", probed.grant, probed.output),
        ),
        Err(failure) => Check::failed(name, &failure),
    };
    match removed {
        Err(error) if check.outcome == Outcome::Ok => Check::fail(
            check.name,
            None,
            format!(
                "{}; and removing {}: {error}",
                check.reason,
                staging.display()
            ),
        ),
        _ => check,
    }
}
