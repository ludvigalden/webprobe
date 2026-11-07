//! `xtask release`: the deterministic release archive, its checksum,
//! and the rendered Homebrew formula. The task packages only — the
//! tag, push, GitHub release, and tap update are operator actions.

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tar::{Builder, Header};

/// The GitHub tap repository a published release updates. Creating the
/// repository is the owner's act at the first tagged release; this
/// tooling never touches it.
pub(crate) const TAP_REPO: &str = "ludvigalden/homebrew-webprobe";

const STABLE_TEMPLATE: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/formulae/webprobe.rb"));
const BETA_TEMPLATE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/formulae/webprobe-beta.rb"
));

const VERSION_MARKER: &str = "__WEBPROBE_RELEASE_VERSION__";
const URL_MARKER: &str = "__WEBPROBE_RELEASE_URL__";
const SHA256_MARKER: &str = "__WEBPROBE_RELEASE_SHA256__";
const MARKERS: [&str; 3] = [VERSION_MARKER, URL_MARKER, SHA256_MARKER];

/// The gzip compression level, pinned so artifact bytes are
/// reproducible across runs of the same release.
const GZIP_LEVEL: u32 = 6;

/// A release channel. The workspace version carries it: a plain
/// `MAJOR.MINOR.PATCH` is stable, a `-beta.N` prerelease is beta.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    Stable,
    Beta,
}

impl Channel {
    fn as_str(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Beta => "beta",
        }
    }

    /// The branch a channel publishes from.
    fn branch(self) -> &'static str {
        match self {
            Channel::Stable => "main",
            Channel::Beta => "beta",
        }
    }
}

/// The tap formula a channel updates. A release touches exactly one
/// formula: stable updates `webprobe` and never `webprobe-beta`; beta
/// updates `webprobe-beta` and never `webprobe` — a beta release can
/// never silently overwrite the stable formula.
pub(crate) fn formula_for(channel: Channel) -> &'static str {
    match channel {
        Channel::Stable => "webprobe",
        Channel::Beta => "webprobe-beta",
    }
}

/// Validates the release surface offline: the workspace version, the
/// resolvable host triple, and both formula templates' marker slots.
/// Nothing is built and nothing is written.
pub(crate) fn check() -> Result<(), Vec<String>> {
    let version = workspace_version();
    let channel = channel_for(version)?;
    let triple = host_triple().map_err(|error| vec![error])?;
    for (template_channel, template) in [
        (Channel::Stable, STABLE_TEMPLATE),
        (Channel::Beta, BETA_TEMPLATE),
    ] {
        check_template(template, template_channel)?;
    }
    println!(
        "release surface ok: version {version} ({}) from {} -> formula {}, host triple {triple}",
        channel.as_str(),
        channel.branch(),
        formula_for(channel)
    );
    Ok(())
}

/// Packages the verified release binary as the deterministic
/// `webprobe-<version>-<triple>.tar.gz` plus its `.sha256` sidecar and
/// the rendered formula under the target directory's `dist/`. Stops at
/// packaging: no tag, no push, no tap update.
pub(crate) fn run(root: &Path, target: Option<&str>) -> Result<(), Vec<String>> {
    let version = workspace_version();
    let channel = channel_for(version)?;
    let triple = target
        .map(str::to_string)
        .map(Ok)
        .unwrap_or_else(host_triple)
        .map_err(|error| vec![error])?;
    let mtime = commit_mtime(root)?;
    let out_dir = target_dir(root)?;
    let binary = build(root, &triple, &out_dir)?;
    verify_version(&binary, version)?;

    let dist = out_dir.join("dist");
    let name = format!("webprobe-{version}-{triple}.tar.gz");
    let gzipped = archive(&binary, mtime)?;
    let tarball = dist.join(&name);
    write(&tarball, &gzipped)?;

    let sha256 = hex_sha256(&gzipped);
    let checksum = dist.join(format!("{name}.sha256"));
    write(&checksum, format!("{sha256}  {name}\n").as_bytes())?;

    let url =
        format!("https://github.com/ludvigalden/webprobe/releases/download/v{version}/{name}");
    let rendered = render(channel, version, &url, &sha256)?;
    let formula_path = dist.join(format!("{}.rb", formula_for(channel)));
    write(&formula_path, rendered.as_bytes())?;

    println!("release {version} ({}) packaged:", channel.as_str());
    println!("  {} ({})", tarball.display(), sha256);
    println!("  {}", checksum.display());
    println!(
        "  {} — the {} channel's formula, rendered",
        formula_path.display(),
        channel.as_str()
    );
    if triple.contains("darwin") {
        println!(
            "  darwin leg: established, not executed on this host; the archive \
             is unverified until a macOS build host runs this leg"
        );
    }
    println!(
        "stopped at packaging: the tag v{version}, the GitHub release, the \
         push, and the {} tap update are operator actions",
        TAP_REPO
    );
    Ok(())
}

/// The workspace version, embedded at compile time: xtask shares the
/// workspace `version`, so the artifact can never name a version the
/// packages do not carry.
fn workspace_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The channel a version routes to, validating the SemVer shape first:
/// three numeric core components; stable carries no prerelease; beta
/// carries exactly `-beta.N` with a numeric N.
fn channel_for(version: &str) -> Result<Channel, Vec<String>> {
    let invalid = |detail: String| vec![format!("invalid version {version:?}: {detail}")];
    let (core, prerelease) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let components: Vec<&str> = core.split('.').collect();
    if components.len() != 3
        || components
            .iter()
            .any(|component| component.is_empty() || !component.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(invalid(
            "expected MAJOR.MINOR.PATCH with numeric components".into(),
        ));
    }
    match prerelease {
        None => Ok(Channel::Stable),
        Some(pre) => match pre.strip_prefix("beta.") {
            Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => Ok(Channel::Beta),
            _ => Err(invalid(
                "the prerelease must be -beta.N (numeric N) for the beta channel".into(),
            )),
        },
    }
}

/// Fails loudly when a formula template has lost or duplicated a
/// marker slot — template drift, never a silent malformed render.
fn check_template(template: &str, channel: Channel) -> Result<(), Vec<String>> {
    for marker in MARKERS {
        let count = template.matches(marker).count();
        if count != 1 {
            return Err(vec![format!(
                "the {} formula template carries {count} {marker} slots; \
                 expected exactly 1; the template has drifted",
                formula_for(channel)
            )]);
        }
    }
    Ok(())
}

/// Renders the channel's formula for one release. Release values
/// carrying a quote or newline are refused rather than rendered into
/// malformed formula text.
fn render(channel: Channel, version: &str, url: &str, sha256: &str) -> Result<String, Vec<String>> {
    let template = match channel {
        Channel::Stable => STABLE_TEMPLATE,
        Channel::Beta => BETA_TEMPLATE,
    };
    check_template(template, channel)?;
    for (what, value) in [("version", version), ("asset URL", url), ("sha256", sha256)] {
        if value.contains('"') || value.contains('\n') || value.contains('\r') {
            return Err(vec![format!(
                "the release {what} carries a quote or newline and cannot be \
                 rendered into a formula"
            )]);
        }
    }
    let rendered = template
        .replace(VERSION_MARKER, version)
        .replace(URL_MARKER, url)
        .replace(SHA256_MARKER, sha256);
    if MARKERS.iter().any(|marker| rendered.contains(*marker)) {
        return Err(vec![
            "a release value carried a formula marker slot name; the formula \
             would be malformed"
                .into(),
        ]);
    }
    Ok(rendered)
}

/// The rustc target triple of the build host, for the artifact name.
fn host_triple() -> Result<String, String> {
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .map_err(|error| format!("cannot run rustc: {error}"))?;
    if !output.status.success() {
        return Err(format!("rustc -vV exited with {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::trim)
        .map(str::to_string)
        .ok_or_else(|| "rustc -vV carries no host triple".into())
}

/// The HEAD commit's committer time, the pinned archive mtime.
fn commit_mtime(root: &Path) -> Result<u64, Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["show", "-s", "--format=%ct", "HEAD"])
        .output()
        .map_err(|error| vec![format!("cannot run git: {error}")])?;
    if !output.status.success() {
        return Err(vec![format!(
            "git show -s --format=%ct HEAD exited with {}",
            output.status
        )]);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .parse::<u64>()
        .map_err(|_| vec!["git did not answer a committer timestamp".into()])
}

/// Builds the release binary for the triple and returns its path. An
/// explicit `--target` (the darwin cross legs) routes through cargo's
/// own target handling; a host without the target's toolchain fails
/// the build loudly.
fn build(root: &Path, triple: &str, out_dir: &Path) -> Result<PathBuf, Vec<String>> {
    let mut command = Command::new("cargo");
    command
        .arg("build")
        .arg("--release")
        .arg("--package")
        .arg("webprobe")
        .arg("--target")
        .arg(triple)
        .current_dir(root);
    let status = command
        .status()
        .map_err(|error| vec![format!("cannot run cargo: {error}")])?;
    if !status.success() {
        return Err(vec![format!(
            "cargo build --release --package webprobe --target {triple} \
             exited with {status}"
        )]);
    }
    Ok(out_dir.join(triple).join("release").join("webprobe"))
}

/// The workspace's cargo target directory, from cargo itself: the
/// build may target a configured `CARGO_TARGET_DIR` outside the tree.
fn target_dir(root: &Path) -> Result<PathBuf, Vec<String>> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(root)
        .output()
        .map_err(|error| vec![format!("cannot run cargo: {error}")])?;
    if !output.status.success() {
        return Err(vec![format!(
            "cargo metadata exited with {}",
            output.status
        )]);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| vec![format!("cargo metadata answered unparseable JSON: {error}")])?;
    match value
        .get("target_directory")
        .and_then(serde_json::Value::as_str)
    {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => Err(vec!["cargo metadata carries no target_directory".into()]),
    }
}

/// The built binary must answer `--version` with the workspace
/// version; a binary that names anything else never ships.
fn verify_version(binary: &Path, version: &str) -> Result<(), Vec<String>> {
    let output = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|error| vec![format!("cannot run {}: {error}", binary.display())])?;
    if !output.status.success() {
        return Err(vec![format!(
            "{} --version exited with {}",
            binary.display(),
            output.status
        )]);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if !text
        .lines()
        .any(|line| line.split_whitespace().next_back() == Some(version))
    {
        return Err(vec![format!(
            "the built binary reports {text:?}; the release version is {version}"
        )]);
    }
    Ok(())
}

/// The deterministic archive bytes: one `webprobe` entry, mode 0755,
/// the commit's mtime, and zeroed ownership, so equal inputs produce
/// equal bytes and equal checksums.
fn archive(binary: &Path, mtime: u64) -> Result<Vec<u8>, Vec<String>> {
    let metadata =
        fs::metadata(binary).map_err(|error| vec![format!("{}: {error}", binary.display())])?;
    let mut header = Header::new_gnu();
    header.set_size(metadata.len());
    header.set_mode(0o755);
    header.set_mtime(mtime);
    header.set_uid(0);
    header.set_gid(0);

    let mut builder = Builder::new(Vec::new());
    let file =
        File::open(binary).map_err(|error| vec![format!("{}: {error}", binary.display())])?;
    builder
        .append_data(&mut header, "webprobe", file)
        .map_err(|error| vec![format!("tar packing failed: {error}")])?;
    let uncompressed = builder
        .into_inner()
        .map_err(|error| vec![format!("tar packing failed: {error}")])?;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(GZIP_LEVEL));
    encoder
        .write_all(&uncompressed)
        .map_err(|error| vec![format!("gzip failed: {error}")])?;
    encoder
        .finish()
        .map_err(|error| vec![format!("gzip failed: {error}")])
}

/// The sha256 digest as lowercase hex.
fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Writes bytes, creating the parent directory first.
fn write(path: &Path, bytes: &[u8]) -> Result<(), Vec<String>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| vec![format!("{}: {error}", parent.display())])?;
    }
    fs::write(path, bytes).map_err(|error| vec![format!("{}: {error}", path.display())])
}
