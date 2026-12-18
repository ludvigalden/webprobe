//! The `browsers` verbs: `install` puts one manifest-pinned build under
//! webprobe's own install root, verified and probed under a lease;
//! `list` shows what is installed; `prune` reclaims old versions.

mod extract;
pub(crate) mod info;
pub(crate) mod layout;
pub(crate) mod probe;
mod prune;
pub(crate) mod realize;
pub(crate) mod resolve;
pub(crate) mod root;
pub(crate) mod served;
mod trust;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use sha2::{Digest, Sha256};
use webprobe_report::{Code, Exit, Format, Level, Value, VerdictRecord};

use crate::Failure;
use crate::interrupt::{self, Shared};
use crate::manifest::{self, Arch, Branding, Entry, Kind, Manifest, Os};
use info::Info;

/// The variant every full chromium install carries.
const FULL: &str = "full";
/// The variant the headless-shell kind installs as: selected only
/// explicitly, never a fallback for a missing full install.
const HEADLESS_SHELL: &str = "headless-shell";

/// The one variant spelling besides `full`, or `full` itself.
pub(crate) fn variant_of(word: &str) -> Result<Variant, String> {
    match word {
        FULL => Ok(Variant::Full),
        HEADLESS_SHELL => Ok(Variant::HeadlessShell),
        other => Err(format!(
            "invalid value `{other}`: expected `{FULL}` or `{HEADLESS_SHELL}`"
        )),
    }
}

/// Which chromium build a verb selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variant {
    Full,
    HeadlessShell,
}

impl Variant {
    /// The kind the variant installs and runs.
    pub(crate) fn kind(self) -> Kind {
        match self {
            Variant::Full => Kind::Chromium,
            Variant::HeadlessShell => Kind::HeadlessShell,
        }
    }
}

const CHROMIUM: &str = "chromium";
const FIREFOX: &str = "firefox";
const WEBKIT: &str = "webkit";

/// One `--engine` spelling: the engines there are, `chromium` the
/// default. Engines are full-class renderers; the light engine is
/// lightpanda alone and has no engine spelling.
pub(crate) fn engine_of(word: &str) -> Result<Engine, String> {
    match word {
        CHROMIUM => Ok(Engine::Chromium),
        FIREFOX => Ok(Engine::Firefox),
        WEBKIT => Ok(Engine::Webkit),
        other => Err(format!(
            "invalid value `{other}`: expected `{CHROMIUM}`, `{FIREFOX}` or `{WEBKIT}`"
        )),
    }
}

/// Which engine a run or install selects beside the class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Engine {
    /// The default: the managed Chrome for Testing build, whose variant
    /// `--variant` still selects.
    #[default]
    Chromium,
    Firefox,
    Webkit,
}

impl Engine {
    pub(crate) fn spelling(self) -> &'static str {
        match self {
            Engine::Chromium => CHROMIUM,
            Engine::Firefox => FIREFOX,
            Engine::Webkit => WEBKIT,
        }
    }

    /// The kind this engine installs and runs under class full.
    pub(crate) fn kind(self, variant: Variant) -> Kind {
        match self {
            Engine::Chromium => variant.kind(),
            Engine::Firefox => Kind::Firefox,
            Engine::Webkit => Kind::Webkit,
        }
    }

    /// The engine as vet names it.
    pub(crate) fn vet(self) -> webprobe_vet::Engine {
        match self {
            Engine::Chromium => webprobe_vet::Engine::Chromium,
            Engine::Firefox => webprobe_vet::Engine::Firefox,
            Engine::Webkit => webprobe_vet::Engine::Webkit,
        }
    }
}

/// Where Google-branded builds read managed policy on Linux.
pub(crate) const GOOGLE_LINUX_POLICY: &str = "/etc/opt/chrome/policies/managed";

/// Where the pinned Chrome-for-Testing builds read managed policy on
/// Linux; every chromium install is a CfT build, so a fresh install
/// records this path, not the Google Chrome one.
pub(crate) const CFT_LINUX_POLICY: &str = "/etc/opt/chrome_for_testing/policies/managed";

pub(crate) const CURRENT: &str = "current";
const CURRENT_STAGED: &str = ".current.tmp";

#[derive(Args)]
pub(crate) struct BrowsersArgs {
    #[command(subcommand)]
    command: BrowsersCommand,
}

#[derive(Subcommand)]
enum BrowsersCommand {
    /// Install a checksum-pinned browser build and make it current
    Install(InstallArgs),
    /// List installed browser builds and mark the current one
    List,
    /// Plan, and with --apply delete, installed browser builds; never
    /// the current one or one in use
    Prune(prune::PruneArgs),
}

#[derive(Args)]
struct InstallArgs {
    /// Install this manifest version instead of the newest one for the
    /// host; only versions the manifest pins are accepted
    #[arg(long = "version", value_name = "VERSION")]
    pinned: Option<String>,
    /// Install the pinned lightpanda build instead of chromium
    #[arg(long)]
    lightpanda: bool,
    /// Install the headless-shell chromium build instead of the full
    /// one; `full` names the default explicitly. A run selects the
    /// shell only through the same variant spelling
    #[arg(long, value_name = "VARIANT", value_parser = variant_of)]
    variant: Option<Variant>,
    /// The engine to install: `chromium` (the default), `firefox` or
    /// `webkit`. A run selects an engine only through the same spelling
    #[arg(long, value_name = "ENGINE", value_parser = engine_of, default_value = "chromium")]
    engine: Engine,
    /// Read the pins from this manifest instead of the one built into
    /// webprobe. Its artifacts must be local `file://` paths, and
    /// WEBPROBE_BROWSERS_HOME must name the install root; meant for
    /// testing installs against local archives
    #[arg(long, value_name = "PATH")]
    manifest_file: Option<PathBuf>,
    /// Install from this already-downloaded artifact instead of
    /// downloading it; it must match the pinned sha256 and size for the
    /// host platform
    #[arg(long, value_name = "PATH")]
    artifact: Option<PathBuf>,
}

/// An artifact the caller handed over, open and already verified
/// against the pin; installing copies from this same descriptor.
struct Handed {
    file: File,
    path: PathBuf,
}

/// Where the bytes an install extracts come from.
enum Source<'a> {
    /// Download the pinned url over https, verifying its server against
    /// these roots.
    Fetch(ureq::tls::RootCerts),
    /// Read the pinned `file://` path of a local manifest.
    Local,
    Adopt(&'a Handed),
}

/// The verb label a parse of `args` would run under.
pub(crate) fn verb_label(second: Option<&std::ffi::OsStr>) -> &'static str {
    match second.and_then(|word| word.to_str()) {
        Some("list") => "browsers list",
        Some("prune") => "browsers prune",
        _ => "browsers install",
    }
}

/// The environment variable that lets a run install a missing managed
/// browser on first use instead of refusing it. Off unless set; the one
/// value it knows is `lightpanda`, so a run never downloads anything
/// else, and never downloads by default.
pub(crate) const INSTALL_ON_FIRST_USE_ENV: &str = "WEBPROBE_INSTALL_ON_FIRST_USE";

/// `resolve::resolve`, except that where `WEBPROBE_INSTALL_ON_FIRST_USE`
/// names `lightpanda` and the class-light run found no managed
/// lightpanda installed, the pinned build is installed first (the
/// `webprobe browsers install --lightpanda` install, under its lock and
/// verification) and the resolution is made again. Overrides, a build
/// relmap serves and a broken install are never replaced by it: only
/// the plain absence of an install is.
pub(crate) fn resolve_installing(
    class: webprobe_lease::Class,
    overrides: &resolve::Overrides,
    shared: &Shared,
) -> Result<(resolve::Resolved, Option<resolve::InUse>), Failure> {
    let first = resolve::resolve(class, overrides);
    let Err(failure) = &first else {
        return first;
    };
    let wanted = std::env::var(INSTALL_ON_FIRST_USE_ENV)
        .is_ok_and(|value| value.split(',').any(|word| word.trim() == "lightpanda"));
    if !wanted
        || class != webprobe_lease::Class::Light
        || failure.code != Some(Code::LightpandaMissing)
        || !failure
            .message
            .contains(": no managed lightpanda is installed")
    {
        return first;
    }
    eprintln!(
        "webprobe: no managed lightpanda is installed; installing the pinned build \
         ({INSTALL_ON_FIRST_USE_ENV}=lightpanda)"
    );
    // The install reports to nowhere: stdout may be a run's own report
    // or a session's wire, and the run's lease events still wait in
    // `pending` for the run's emitter, so they are set aside and put
    // back, and the install's own events are dropped.
    let mut emitter = webprobe_report::Emitter::new(
        Format::Text,
        Level::DEFAULT,
        std::io::sink(),
        std::io::sink(),
        webprobe_report::Secrets::new(),
    );
    let stashed = std::mem::take(&mut interrupt::lock(shared).pending);
    let args = InstallArgs {
        pinned: None,
        lightpanda: true,
        variant: None,
        engine: Engine::Chromium,
        manifest_file: None,
        artifact: None,
    };
    let installed = install(&args, shared, &mut emitter);
    {
        let mut state = interrupt::lock(shared);
        state.pending.clear();
        state.pending.extend(stashed);
    }
    installed.map_err(|failure| {
        Failure::coded(
            Code::LightpandaMissing,
            format!(
                "{INSTALL_ON_FIRST_USE_ENV}=lightpanda asked for the missing lightpanda to be \
                 installed, and the install failed: {}",
                failure.message
            ),
        )
    })?;
    resolve::resolve(class, overrides)
}

pub(crate) fn browsers(args: BrowsersArgs, shared: &Shared) -> Exit {
    match args.command {
        BrowsersCommand::Install(install_args) => present(
            "browsers install",
            |emitter| install(&install_args, shared, emitter),
            shared,
        ),
        BrowsersCommand::List => present("browsers list", |_| list(), shared),
        // Prune presents its own plan in the caller's format.
        BrowsersCommand::Prune(prune_args) => prune::prune(&prune_args, shared),
    }
}

fn present(
    verb: &'static str,
    body: impl FnOnce(&mut crate::Terminal) -> Result<VerdictRecord, Failure>,
    shared: &Shared,
) -> Exit {
    // One terminal for the whole verb: lease events written during the
    // install and the verdict at the end share it.
    let mut emitter = webprobe_report::Emitter::new(
        Format::Text,
        Level::DEFAULT,
        std::io::stdout(),
        std::io::stderr(),
        webprobe_report::Secrets::new(),
    );
    let outcome = body(&mut emitter).map(|verdict| crate::Vetted {
        events: Vec::new(),
        verdict: verdict.with_field("verb", Value::str(verb)),
    });
    let (events, mut said) = crate::decide(outcome, shared);
    for message in said.drain(..) {
        eprintln!("webprobe: {message}");
    }
    crate::deliver(emitter, events, said, shared)
}

/// `webprobe relmap-library`: the carried library, as relmap reads it.
pub(crate) fn relmap_library() -> Exit {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(served::LIBRARY.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Exit::Pass,
        Err(error) => {
            eprintln!("webprobe: relmap-library: {error}");
            Exit::Infra
        }
    }
}

/// The host's manifest platform, or `browser-install-missing` naming a
/// platform no build is pinned for.
pub(crate) fn host_platform() -> Result<(Os, Arch), Failure> {
    let os = match std::env::consts::OS {
        "linux" => Some(Os::Linux),
        "macos" => Some(Os::Macos),
        _ => None,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => Some(Arch::Arm64),
        "x86_64" => Some(Arch::X64),
        _ => None,
    };
    os.zip(arch).ok_or_else(|| {
        Failure::coded(
            Code::BrowserInstallMissing,
            format!(
                "no browser build is pinned for the platform {}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
        )
    })
}

/// The manifest an install reads: the embedded one, or a caller's local
/// one, which only an explicit install root may receive.
fn load_manifest(args: &InstallArgs) -> Result<Manifest, Failure> {
    manifest_from(args.manifest_file.as_deref())
}

/// The embedded manifest, or the local one at `path`, which only an
/// explicit install root may use.
pub(crate) fn manifest_from(path: Option<&Path>) -> Result<Manifest, Failure> {
    let Some(path) = path else {
        return manifest::embedded()
            .map_err(|error| Failure::infra(format!("browsers: the built-in manifest: {error}")));
    };
    if std::env::var_os(root::HOME_ENV).is_none() {
        return Err(Failure::usage(format!(
            "--manifest-file needs {} to name the install root; a local manifest never \
             installs into the default root",
            root::HOME_ENV
        )));
    }
    let text = fs::read_to_string(path)
        .map_err(|error| Failure::usage(format!("--manifest-file {}: {error}", path.display())))?;
    Manifest::parse_local(&text)
        .map_err(|error| Failure::usage(format!("--manifest-file {}: {error}", path.display())))
}

fn select<'m>(manifest: &'m Manifest, args: &InstallArgs) -> Result<&'m Entry, Failure> {
    if args.lightpanda && args.variant.is_some() {
        return Err(Failure::usage(
            "--variant names a chromium build, so it cannot combine with --lightpanda".to_owned(),
        ));
    }
    if args.lightpanda && args.engine != Engine::Chromium {
        return Err(Failure::usage(format!(
            "--engine {} names a full-class engine, so it cannot combine with --lightpanda",
            args.engine.spelling()
        )));
    }
    if args.variant.is_some() && args.engine != Engine::Chromium {
        return Err(Failure::usage(format!(
            "--variant names a chromium build, so it cannot combine with --engine {}",
            args.engine.spelling()
        )));
    }
    let (os, arch) = host_platform()?;
    let kind = if args.lightpanda {
        Kind::Lightpanda
    } else {
        args.engine.kind(args.variant.unwrap_or(Variant::Full))
    };
    let candidates: Vec<&Entry> = manifest
        .entries()
        .iter()
        .filter(|entry| entry.kind() == kind && entry.os() == os && entry.arch() == arch)
        .collect();
    let Some(newest) = candidates.last() else {
        return Err(Failure::coded(
            Code::BrowserInstallMissing,
            format!(
                "the manifest pins no {} build for the platform {}-{}",
                kind.spelling(),
                os.spelling(),
                arch.spelling()
            ),
        ));
    };
    match &args.pinned {
        None => Ok(newest),
        Some(version) => candidates
            .iter()
            .find(|entry| entry.version() == version)
            .copied()
            .ok_or_else(|| {
                let available: Vec<&str> = candidates.iter().map(|entry| entry.version()).collect();
                Failure::usage(format!(
                    "--version {version} is not pinned for {} on {}-{}; available: {}",
                    kind.spelling(),
                    os.spelling(),
                    arch.spelling(),
                    available.join(", ")
                ))
            }),
    }
}

fn install<O: Write, E: Write>(
    args: &InstallArgs,
    shared: &Shared,
    emitter: &mut webprobe_report::Emitter<O, E>,
) -> Result<VerdictRecord, Failure> {
    let manifest = load_manifest(args)?;
    let entry = select(&manifest, args)?;
    // Verified before the root, its directories or the lock exist, so a
    // refused artifact writes nothing.
    let handed = match &args.artifact {
        Some(path) => Some(open_artifact(path, entry)?),
        None => None,
    };
    // The trust roots are read before the root exists too, so a trust
    // setting that cannot be honoured writes nothing either.
    let source = match (&handed, manifest::local_path(entry.url())) {
        (Some(handed), _) => Source::Adopt(handed),
        (None, Some(_)) => Source::Local,
        (None, None) => Source::Fetch(trust::roots()?),
    };
    let root = root::install_root()?;
    root::refuse_shared(&root)?;
    root::make_dirs(&root)?;
    let _lock = root::lock(&root)?;

    // Under the lock no other install runs, so earlier leftovers are
    // only ever a killed install's unpublished copies.
    let staging_root = root.join(root::STAGING);
    remove_tree(&staging_root)?;
    let kind_dir = root.join(entry.kind().spelling());
    root::make_dirs(&kind_dir)?;
    let leftover = kind_dir.join(CURRENT_STAGED);
    if fs::symlink_metadata(&leftover).is_ok() {
        fs::remove_file(&leftover).map_err(|error| io_failure(&leftover, &error))?;
    }

    let version_dir = kind_dir.join(entry.version());
    if fs::symlink_metadata(&version_dir).is_ok() {
        let info = reverify(entry, &version_dir)?;
        let switched = {
            let _run = interrupt::lock(shared);
            point_current(&kind_dir, entry.version())?
        };
        return Ok(installed(entry, &version_dir, &info, false, switched));
    }

    let staging = staging_root.join(format!("{}-{}", entry.kind().spelling(), entry.version()));
    // Registered before it exists, so a signal at any point removes it.
    interrupt::lock(shared).staged.push(staging_root.clone());
    root::make_dirs(&staging)?;
    let result = stage_and_publish(
        entry,
        &source,
        &staging,
        &kind_dir,
        &version_dir,
        shared,
        emitter,
    );
    let cleaned = remove_tree(&staging_root);
    interrupt::lock(shared)
        .staged
        .retain(|dir| *dir != staging_root);
    let (info, switched) = result?;
    cleaned?;
    Ok(installed(entry, &version_dir, &info, true, switched))
}

/// Download or adopt, verify, extract, probe and record into `staging`,
/// then publish the tree as `version_dir` with one rename and point
/// `current` at it. Returns the record and whether `current` moved.
fn stage_and_publish<O: Write, E: Write>(
    entry: &Entry,
    source: &Source<'_>,
    staging: &Path,
    kind_dir: &Path,
    version_dir: &Path,
    shared: &Shared,
    emitter: &mut webprobe_report::Emitter<O, E>,
) -> Result<(Info, bool), Failure> {
    let artifact = staging.join("artifact");
    download(entry, source, &artifact)?;
    let tree = staging.join("tree");
    root::make_dirs(&tree)?;
    // Where the binary sits in the tree is the layout the carried
    // library relmap serves from declares too.
    let binary = layout::binary(
        entry.kind().spelling(),
        entry.os().spelling(),
        entry.arch().spelling(),
    )
    .ok_or_else(|| {
        Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!("no binary layout is known for {}", entry.label()),
        )
    })?;
    let branding = match entry.kind() {
        Kind::Chromium | Kind::HeadlessShell => {
            extract::unzip(&artifact, &tree)?;
            let top = binary.split('/').next().unwrap_or_default().to_owned();
            Some(read_branding(&tree, &top, entry)?)
        }
        Kind::Lightpanda => {
            copy_executable(&artifact, &tree.join(&binary))?;
            None
        }
        Kind::Firefox | Kind::Webkit => {
            extract::unzip(&artifact, &tree)?;
            None
        }
    };
    fs::remove_file(&artifact).map_err(|error| io_failure(&artifact, &error))?;
    let binary_path = tree.join(&binary);
    if !info::is_executable(&binary_path) {
        return Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!("the archive holds no executable `{binary}`"),
        ));
    }
    let policy_path = match branding {
        None => None,
        Some(Branding::Google) if entry.os() == Os::Linux => Some(CFT_LINUX_POLICY.to_owned()),
        Some(other) => {
            return Err(Failure::coded(
                Code::BrowserInstallUnverifiable,
                format!(
                    "no managed-policy path is established for {} builds on {}",
                    other.spelling(),
                    entry.os().spelling()
                ),
            ));
        }
    };
    let probed = probe::version(
        &probe::Target::installing(entry),
        &binary_path,
        staging,
        shared,
        emitter,
    )?;
    let binary_sha256 =
        info::sha256_file(&binary_path).map_err(|error| io_failure(&binary_path, &error))?;
    let info = Info {
        kind: entry.kind().spelling().to_owned(),
        variant: match entry.kind() {
            Kind::Chromium => Some(FULL.to_owned()),
            Kind::HeadlessShell => Some(HEADLESS_SHELL.to_owned()),
            Kind::Lightpanda | Kind::Firefox | Kind::Webkit => None,
        },
        version: entry.version().to_owned(),
        revision: entry.revision().map(str::to_owned),
        platform: format!("{}-{}", entry.os().spelling(), entry.arch().spelling()),
        url: entry.url().to_owned(),
        sha256: entry.sha256().to_owned(),
        size: entry.size(),
        binary,
        binary_sha256,
        installed_at_ms: webprobe_lease::now_ms().map_err(crate::lease::lease_failure)?,
        branding: branding.map(|b| b.spelling().to_owned()),
        policy_path,
        probe_output: probed.output,
        probe_grant: probed.grant,
    };
    info.write(&tree)?;
    info::sync_dir(&tree)?;
    // Under the run lock: a signal's cleanup removes the staging tree
    // while holding it, so it can never empty a tree mid-publication,
    // and once it has begun this step never runs.
    let _run = interrupt::lock(shared);
    // A rename onto an existing empty directory would replace it.
    if fs::symlink_metadata(version_dir).is_ok() {
        return Err(Failure::infra(format!(
            "browsers: {} appeared during the install",
            version_dir.display()
        )));
    }
    fs::rename(&tree, version_dir).map_err(|error| io_failure(version_dir, &error))?;
    info::sync_dir(kind_dir)?;
    let switched = point_current(kind_dir, entry.version())?;
    Ok((info, switched))
}

/// Open a handed artifact without following a final symlink and check
/// its size and sha256 against the pin. A symlink or a non-regular file
/// is unverifiable; wrong bytes are a checksum mismatch.
fn open_artifact(path: &Path, entry: &Entry) -> Result<Handed, Failure> {
    // O_NONBLOCK keeps a fifo from blocking the open; it is refused below.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) => Failure::coded(
                Code::BrowserInstallUnverifiable,
                format!(
                    "--artifact {} is a symlink; pass the artifact itself",
                    path.display()
                ),
            ),
            _ => Failure::coded(
                Code::BrowserInstallMissing,
                format!("--artifact {}: {error}", path.display()),
            ),
        })?;
    let meta = file.metadata().map_err(|error| io_failure(path, &error))?;
    if !meta.is_file() {
        return Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!("--artifact {} is not a regular file", path.display()),
        ));
    }
    let label = path.display().to_string();
    if meta.len() != entry.size() {
        return Err(Failure::coded(
            Code::BrowserChecksumMismatch,
            format!(
                "{label}: {} bytes; the manifest pins {} bytes with sha256 {}",
                meta.len(),
                entry.size(),
                entry.sha256()
            ),
        ));
    }
    let (size, digest) = stream(&file, &mut io::sink(), entry.size(), &label)?;
    check_pin(entry, &label, size, &digest)?;
    Ok(Handed {
        file,
        path: path.to_owned(),
    })
}

/// A short, long or different artifact is `browser-checksum-mismatch`.
fn check_pin(entry: &Entry, label: &str, size: u64, digest: &str) -> Result<(), Failure> {
    if size != entry.size() || digest != entry.sha256() {
        return Err(Failure::coded(
            Code::BrowserChecksumMismatch,
            format!(
                "{label}: got {size} bytes with sha256 {digest}; the manifest pins {} bytes with \
                 sha256 {}",
                entry.size(),
                entry.sha256()
            ),
        ));
    }
    Ok(())
}

/// Stream the artifact into `to`, hashing as it lands, and compare
/// against the pin before anything reads it. An adopted artifact is
/// copied from its verified descriptor and checked again.
fn download(entry: &Entry, source: &Source<'_>, to: &Path) -> Result<(), Failure> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)
        .map_err(|error| io_failure(to, &error))?;
    let limit = entry.size();
    let (label, size, digest) = match source {
        Source::Adopt(handed) => {
            let mut file = &handed.file;
            file.seek(SeekFrom::Start(0))
                .map_err(|error| io_failure(&handed.path, &error))?;
            let label = handed.path.display().to_string();
            let (size, digest) = stream(file, &mut out, limit, &label)?;
            (label, size, digest)
        }
        Source::Local => {
            let path = manifest::local_path(entry.url()).ok_or_else(|| {
                Failure::infra(format!("{} is not a local artifact", entry.url()))
            })?;
            let source = File::open(path).map_err(|error| {
                Failure::coded(
                    Code::BrowserInstallMissing,
                    format!("{}: {error}", path.display()),
                )
            })?;
            let (size, digest) = stream(source, &mut out, limit, entry.url())?;
            (entry.url().to_owned(), size, digest)
        }
        Source::Fetch(roots) => {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .https_only(true)
                .max_redirects(5)
                .timeout_connect(Some(Duration::from_secs(30)))
                .timeout_recv_body(Some(Duration::from_secs(600)))
                // The pin is over the bytes as stored.
                .accept_encoding(ureq::config::AutoHeaderValue::None)
                // Verification stays on: only which roots it trusts is
                // the host's to say.
                .tls_config(
                    ureq::tls::TlsConfig::builder()
                        .root_certs(roots.clone())
                        .build(),
                )
                .build()
                .into();
            let response = agent.get(entry.url()).call().map_err(|error| {
                Failure::coded(
                    Code::BrowserInstallMissing,
                    format!("GET {}: {error}", entry.url()),
                )
            })?;
            let reader = response
                .into_body()
                .into_with_config()
                .limit(limit.saturating_add(1))
                .reader();
            let (size, digest) = stream(reader, &mut out, limit, entry.url())?;
            (entry.url().to_owned(), size, digest)
        }
    };
    out.sync_all().map_err(|error| io_failure(to, &error))?;
    check_pin(entry, &label, size, &digest)
}

/// Copy at most `limit + 1` bytes, so an oversized artifact is caught
/// without reading it all.
fn stream(
    mut from: impl Read,
    to: &mut impl Write,
    limit: u64,
    url: &str,
) -> Result<(u64, String), Failure> {
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(Failure::coded(
                    Code::BrowserChecksumMismatch,
                    format!("{url}: the download broke off after {size} bytes: {error}"),
                ));
            }
        };
        size += read as u64;
        hasher.update(&buffer[..read]);
        to.write_all(&buffer[..read])
            .map_err(|error| Failure::infra(format!("browsers: writing the download: {error}")))?;
        if size > limit {
            break;
        }
    }
    Ok((size, info::hex(&hasher.finalize())))
}

/// The branding the build itself declares, which must equal the pin.
fn read_branding(tree: &Path, top: &str, entry: &Entry) -> Result<Branding, Failure> {
    let declared = match entry.os() {
        Os::Linux => {
            let about = tree.join(top).join("ABOUT");
            let mut text = String::new();
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&about)
                .and_then(|file| file.take(4096).read_to_string(&mut text))
                .map_err(|error| {
                    Failure::coded(
                        Code::BrowserInstallUnverifiable,
                        format!("{}: {error}", about.display()),
                    )
                })?;
            match text.lines().next().map(str::trim) {
                Some("Google Chrome") => Some(Branding::Google),
                _ => None,
            }
        }
        Os::Macos => {
            if entry.kind() == Kind::HeadlessShell {
                // The mac shell archive carries one bare binary: no
                // ABOUT, no app bundle, nothing to declare branding
                // with. The pin is the only claim, and the probe still
                // names the build.
                return entry.branding().ok_or_else(|| {
                    Failure::infra("a headless-shell pin carries no branding".to_owned())
                });
            }
            fs::symlink_metadata(tree.join(top).join("Google Chrome for Testing.app"))
                .is_ok_and(|meta| meta.is_dir())
                .then_some(Branding::Google)
        }
    };
    match (declared, entry.branding()) {
        (Some(found), Some(pinned)) if found == pinned => Ok(found),
        (found, pinned) => Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!(
                "the build declares branding {}, the manifest pins {}",
                found.map_or("unknown", Branding::spelling),
                pinned.map_or("none", Branding::spelling)
            ),
        )),
    }
}

fn copy_executable(from: &Path, to: &Path) -> Result<(), Failure> {
    let mut source = File::open(from).map_err(|error| io_failure(from, &error))?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)
        .map_err(|error| io_failure(to, &error))?;
    io::copy(&mut source, &mut out).map_err(|error| io_failure(to, &error))?;
    out.sync_all().map_err(|error| io_failure(to, &error))
}

/// An installed version, checked again: its record must name exactly
/// this pin and its binary must still hash as recorded. Anything else
/// is refused; live files are never downloaded over.
fn reverify(entry: &Entry, version_dir: &Path) -> Result<Info, Failure> {
    let meta =
        fs::symlink_metadata(version_dir).map_err(|error| io_failure(version_dir, &error))?;
    if !meta.is_dir() {
        return Err(Failure::coded(
            Code::BrowserInstallUnverifiable,
            format!("{} is not a directory", version_dir.display()),
        ));
    }
    let info = Info::read(version_dir)?;
    let mismatch = |what: &str, found: &str, pinned: &str| {
        Failure::coded(
            Code::BrowserChecksumMismatch,
            format!(
                "{}: the installed {what} is {found}, the manifest pins {pinned}; refusing to \
                 install over it",
                version_dir.display()
            ),
        )
    };
    if info.kind != entry.kind().spelling() || info.version != entry.version() {
        return Err(mismatch(
            "build",
            &format!("{} {}", info.kind, info.version),
            &format!("{} {}", entry.kind().spelling(), entry.version()),
        ));
    }
    if info.sha256 != entry.sha256() {
        return Err(mismatch("artifact sha256", &info.sha256, entry.sha256()));
    }
    if info.size != entry.size() {
        return Err(mismatch(
            "artifact size",
            &info.size.to_string(),
            &entry.size().to_string(),
        ));
    }
    if info.url != entry.url() {
        return Err(mismatch("artifact url", &info.url, entry.url()));
    }
    let binary = version_dir.join(&info.binary);
    if !info::is_executable(&binary) {
        return Err(Failure::coded(
            Code::BrowserInstallMissing,
            format!("{} is missing or not executable", binary.display()),
        ));
    }
    let found = info::sha256_file(&binary).map_err(|error| io_failure(&binary, &error))?;
    if found != info.binary_sha256 {
        return Err(Failure::coded(
            Code::BrowserChecksumMismatch,
            format!(
                "{} hashes to {found}, its install recorded {}",
                binary.display(),
                info.binary_sha256
            ),
        ));
    }
    Ok(info)
}

/// Point `current` at `version` by renaming a fresh symlink over it, so
/// a reader sees the old target or the new one, never neither. Returns
/// whether it changed.
fn point_current(kind_dir: &Path, version: &str) -> Result<bool, Failure> {
    let current = kind_dir.join(CURRENT);
    if fs::read_link(&current).is_ok_and(|target| target == Path::new(version)) {
        return Ok(false);
    }
    let staged = kind_dir.join(CURRENT_STAGED);
    std::os::unix::fs::symlink(version, &staged).map_err(|error| io_failure(&staged, &error))?;
    if let Err(error) = fs::rename(&staged, &current) {
        let _ = fs::remove_file(&staged);
        return Err(io_failure(&current, &error));
    }
    info::sync_dir(kind_dir)?;
    Ok(true)
}

fn installed(
    entry: &Entry,
    version_dir: &Path,
    info: &Info,
    fresh: bool,
    switched: bool,
) -> VerdictRecord {
    let action = if fresh {
        "installed"
    } else {
        "already installed and verified"
    };
    let current = if switched {
        "now current"
    } else {
        "already current"
    };
    VerdictRecord::new(Exit::Pass)
        .with_reason(format!(
            "{action}: {} at {}; {current}",
            entry.label(),
            version_dir.display()
        ))
        .with_field("kind", Value::str(&info.kind))
        .with_field("version", Value::str(&info.version))
        .with_field("path", Value::str(version_dir.to_string_lossy()))
        .with_field("sha256", Value::str(&info.sha256))
        .with_field("probe", Value::str(&info.probe_output))
        .with_field("grant", Value::str(&info.probe_grant))
        .with_line(format!(
            "probe grant {}: {}",
            info.probe_grant, info.probe_output
        ))
}

/// List every installed version per kind and mark `current`. A version
/// without a readable record, or a `current` that names no installed
/// version, is reported and fails the listing.
fn list() -> Result<VerdictRecord, Failure> {
    let root = root::install_root()?;
    root::refuse_shared(&root)?;
    let mut lines = Vec::new();
    let mut broken: Vec<(Code, String)> = Vec::new();
    let mut count = 0usize;
    for kind in Kind::ALL {
        let kind_dir = root.join(kind.spelling());
        let entries = match fs::read_dir(&kind_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_failure(&kind_dir, &error)),
        };
        let mut versions = Vec::new();
        for item in entries {
            let item = item.map_err(|error| io_failure(&kind_dir, &error))?;
            let name = item.file_name().to_string_lossy().into_owned();
            // A version's in-use lock sits beside it, never inside it.
            if name == CURRENT || name.starts_with('.') || name.ends_with(resolve::INUSE_SUFFIX) {
                continue;
            }
            versions.push(name);
        }
        versions.sort();
        let current = match fs::symlink_metadata(kind_dir.join(CURRENT)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(io_failure(&kind_dir.join(CURRENT), &error)),
            Ok(meta) if !meta.file_type().is_symlink() => {
                broken.push((
                    Code::BrowserInstallUnverifiable,
                    format!("{}/{CURRENT} is not a symlink", kind.spelling()),
                ));
                None
            }
            Ok(_) => fs::read_link(kind_dir.join(CURRENT))
                .ok()
                .map(|target| target.to_string_lossy().into_owned()),
        };
        for version in &versions {
            let marker = if current.as_deref() == Some(version.as_str()) {
                " (current)"
            } else {
                ""
            };
            match Info::read(&kind_dir.join(version)) {
                Ok(info) if info.kind == kind.spelling() && info.version == *version => {
                    count += 1;
                    lines.push(format!(
                        "{} {version}{marker} {}",
                        kind.spelling(),
                        kind_dir.join(version).display()
                    ));
                }
                Ok(info) => broken.push((
                    Code::BrowserInstallUnverifiable,
                    format!(
                        "{}/{version} records {} {}",
                        kind.spelling(),
                        info.kind,
                        info.version
                    ),
                )),
                Err(failure) => broken.push((
                    Code::BrowserInstallUnverifiable,
                    format!("{}/{version}: {}", kind.spelling(), failure.message),
                )),
            }
        }
        if let Some(target) = &current {
            let plain = !target.contains('/') && !target.starts_with('.');
            let ok =
                plain && versions.contains(target) && Info::read(&kind_dir.join(target)).is_ok();
            if !ok {
                broken.push((
                    Code::BrowserInstallMissing,
                    format!(
                        "{}/{CURRENT} points at `{target}`, which is no installed version",
                        kind.spelling()
                    ),
                ));
            }
        }
    }
    if let Some((code, _)) = broken.first() {
        let detail: Vec<&str> = broken.iter().map(|(_, why)| why.as_str()).collect();
        return Err(Failure::coded(*code, detail.join("; ")));
    }
    let plural = if count == 1 { "version" } else { "versions" };
    let mut record = VerdictRecord::new(Exit::Pass)
        .with_reason(format!(
            "{count} installed {plural} under {}",
            root.display()
        ))
        .with_field("root", Value::str(root.to_string_lossy()))
        .with_field("installed", Value::int(count as i64));
    for line in lines {
        record = record.with_line(line);
    }
    Ok(record)
}

/// Remove a staging tree; absent is fine.
fn remove_tree(path: &Path) -> Result<(), Failure> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_failure(path, &error)),
    }
}

fn io_failure(path: &Path, error: &io::Error) -> Failure {
    Failure::infra(format!("browsers: {}: {error}", path.display()))
}
