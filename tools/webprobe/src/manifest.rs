//! The browser manifest: every installable browser build, pinned by URL,
//! size and sha256, embedded in the binary. Parsing fails closed: no
//! default, and only the canonical text is accepted.

use std::cmp::Ordering;
use std::fmt;
use std::path::{Component, Path};

use serde_json::{Map, Value};

/// The manifest as committed, embedded at build time.
const EMBEDDED: &str = include_str!("../browsers.manifest.json");

const SCHEMA_VERSION: u64 = 1;

const CFT_ORIGIN: &str = "https://storage.googleapis.com/chrome-for-testing-public";
const LIGHTPANDA_ORIGIN: &str = "https://github.com/lightpanda-io/browser/releases/download";

const MANIFEST_KEYS: [&str; 3] = ["schemaVersion", "provenance", "entries"];
const ENTRY_KEYS: [&str; 9] = [
    "kind", "os", "arch", "version", "revision", "url", "sha256", "size", "branding",
];
const PROVENANCE_KEYS: [&str; 12] = [
    "built",
    "chromium_source",
    "chromium_sha256",
    "chromium_linux_arm64",
    "chromium_playwright_cdn",
    "headless_shell_source",
    "lightpanda_source",
    "lightpanda_sha256",
    "firefox_source",
    "webkit_source",
    "playwright_sha256",
    "webkit_macos",
];

/// Parse the embedded manifest.
pub fn embedded() -> Result<Manifest, ManifestError> {
    Manifest::parse(EMBEDDED)
}

/// Where an entry's artifact may come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Exactly [`artifact_url`]: the only origin the embedded manifest
    /// and [`Manifest::parse`] accept.
    Pinned,
    /// An absolute `file://` path whose file name is the pinned
    /// artifact's, for a manifest the caller supplies explicitly.
    Local,
}

/// Why a manifest was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError {
    reason: String,
}

impl ManifestError {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    fn at(entry: &str, reason: impl fmt::Display) -> Self {
        Self::new(format!("{entry}: {reason}"))
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for ManifestError {}

/// The browser an entry installs. The headless shell is its own kind,
/// not a variant of chromium: it installs beside `chromium/` under its
/// own directory and is selected only by an explicit variant. Firefox
/// and WebKit are engine kinds: full-class renderers selected beside
/// the class through `--engine`, each its own install directory.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A Chrome for Testing build: the full browser.
    Chromium,
    /// The Chrome for Testing headless shell: the same version and
    /// branding discipline, a lighter headless-only binary.
    HeadlessShell,
    Lightpanda,
    /// The pinned playwright CDN Firefox build, the `--engine firefox`
    /// full-class renderer.
    Firefox,
    /// The pinned playwright CDN WebKit build, the `--engine webkit`
    /// full-class renderer.
    Webkit,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Chromium,
        Kind::HeadlessShell,
        Kind::Lightpanda,
        Kind::Firefox,
        Kind::Webkit,
    ];

    /// Whether the kind is a Chrome for Testing chromium build, which
    /// carries a revision and a branding.
    pub fn is_cft(self) -> bool {
        matches!(self, Kind::Chromium | Kind::HeadlessShell)
    }

    pub fn spelling(self) -> &'static str {
        match self {
            Kind::Chromium => "chromium",
            Kind::HeadlessShell => "headless-shell",
            Kind::Lightpanda => "lightpanda",
            Kind::Firefox => "firefox",
            Kind::Webkit => "webkit",
        }
    }

    fn from_spelling(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.spelling() == word)
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Os {
    Linux,
    Macos,
}

impl Os {
    pub const ALL: [Os; 2] = [Os::Linux, Os::Macos];

    pub fn spelling(self) -> &'static str {
        match self {
            Os::Linux => "linux",
            Os::Macos => "macos",
        }
    }

    fn from_spelling(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|os| os.spelling() == word)
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Arch {
    Arm64,
    X64,
}

impl Arch {
    pub const ALL: [Arch; 2] = [Arch::Arm64, Arch::X64];

    pub fn spelling(self) -> &'static str {
        match self {
            Arch::Arm64 => "arm64",
            Arch::X64 => "x64",
        }
    }

    fn from_spelling(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|arch| arch.spelling() == word)
    }
}

/// Whose build a chromium entry is; it decides the managed-policy path.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Branding {
    Google,
}

impl Branding {
    pub fn spelling(self) -> &'static str {
        match self {
            Branding::Google => "google",
        }
    }

    fn from_spelling(word: &str) -> Option<Self> {
        (word == "google").then_some(Branding::Google)
    }
}

/// The one URL an entry may name: the full Chrome for Testing zip, the
/// Chrome for Testing headless-shell zip, the bare lightpanda release
/// asset, or the pinned playwright CDN engine zip, for exactly this
/// version. The engine builds are keyed by playwright's build revision,
/// not by the browser version, so the revision is pinned beside the
/// version as a constant of the manifest build.
pub fn artifact_url(kind: Kind, os: Os, arch: Arch, version: &str) -> String {
    match kind {
        Kind::Chromium | Kind::HeadlessShell => {
            let platform = cft_platform(os, arch);
            let build = match kind {
                Kind::HeadlessShell => "chrome-headless-shell",
                _ => "chrome",
            };
            format!("{CFT_ORIGIN}/{version}/{platform}/{build}-{platform}.zip")
        }
        Kind::Lightpanda => {
            let arch = match arch {
                Arch::Arm64 => "aarch64",
                Arch::X64 => "x86_64",
            };
            format!(
                "{LIGHTPANDA_ORIGIN}/{version}/lightpanda-{arch}-{}",
                os.spelling()
            )
        }
        Kind::Firefox | Kind::Webkit => {
            let (engine, revision) = match kind {
                Kind::Firefox => ("firefox", FIREFOX_BUILD),
                _ => ("webkit", WEBKIT_BUILD),
            };
            format!(
                "{PLAYWRIGHT_CDN_ORIGIN}/{engine}/{revision}/{engine}-{}.zip",
                playwright_platform(kind, os, arch)
            )
        }
    }
}

/// The playwright CDN builds the engine entries pin.
const PLAYWRIGHT_CDN_ORIGIN: &str = "https://cdn.playwright.dev/dbazure/download/playwright/builds";
/// The Firefox build of playwright 1.65.0's browsers.json.
const FIREFOX_BUILD: &str = "1572";
/// The WebKit build of playwright 1.65.0's browsers.json (the linux
/// revision; the mac revision is overridden and macos stays unpinned).
const WEBKIT_BUILD: &str = "2388";

/// Playwright's name for an engine platform.
fn playwright_platform(kind: Kind, os: Os, arch: Arch) -> &'static str {
    let arch = match arch {
        Arch::Arm64 => "-arm64",
        Arch::X64 => "",
    };
    match (kind, os, arch) {
        (Kind::Firefox, Os::Linux, "") => "ubuntu-24.04",
        (Kind::Firefox, Os::Linux, "-arm64") => "ubuntu-24.04-arm64",
        (Kind::Firefox, Os::Macos, "") => "mac",
        (Kind::Firefox, Os::Macos, "-arm64") => "mac-arm64",
        // WebKit's mac zips are macOS-version-specific and ride an
        // overridden revision; no macos webkit build is pinned, so this
        // spelling is never the expected URL of a pinned entry.
        (Kind::Webkit, Os::Linux, "") => "ubuntu-24.04",
        (Kind::Webkit, Os::Linux, "-arm64") => "ubuntu-24.04-arm64",
        (Kind::Webkit, Os::Macos, _) => "mac-unpinned",
        _ => "unreachable",
    }
}

/// Chrome for Testing's name for a platform.
pub fn cft_platform(os: Os, arch: Arch) -> &'static str {
    match (os, arch) {
        (Os::Linux, Arch::Arm64) => "linux-arm64",
        (Os::Linux, Arch::X64) => "linux64",
        (Os::Macos, Arch::Arm64) => "mac-arm64",
        (Os::Macos, Arch::X64) => "mac-x64",
    }
}

/// One installable build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    kind: Kind,
    os: Os,
    arch: Arch,
    version: String,
    /// The release's numeric components, for ordering.
    components: Vec<u64>,
    revision: Option<String>,
    url: String,
    sha256: String,
    size: u64,
    branding: Option<Branding>,
}

impl Entry {
    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn os(&self) -> Os {
        self.os
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn revision(&self) -> Option<&str> {
        self.revision.as_deref()
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Lower-case hex sha256 of the artifact as downloaded.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The artifact's size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn branding(&self) -> Option<Branding> {
        self.branding
    }

    /// `kind os arch version`, as diagnostics name an entry.
    pub fn label(&self) -> String {
        format!(
            "{} {} {} {}",
            self.kind.spelling(),
            self.os.spelling(),
            self.arch.spelling(),
            self.version
        )
    }

    fn order(&self, other: &Self) -> Ordering {
        (self.kind, self.os, self.arch, &self.components).cmp(&(
            other.kind,
            other.os,
            other.arch,
            &other.components,
        ))
    }
}

/// Where the pins came from, as the builder recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    fields: Vec<(&'static str, String)>,
}

impl Provenance {
    /// The UTC date the manifest was built, `YYYY-MM-DD`.
    pub fn built(&self) -> &str {
        self.field("built")
    }

    fn field(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|(name, _)| *name == key)
            .map_or("", |(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    provenance: Provenance,
    /// Sorted by kind, os, arch, then numeric version.
    entries: Vec<Entry>,
    local: bool,
}

impl Manifest {
    /// Parse a manifest text. The text must be the canonical rendering
    /// of what it parses to, so a reordered, reformatted or duplicated
    /// key is refused too.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        Self::parse_from(text, Origin::Pinned)
    }

    /// Parse a caller-supplied manifest whose artifacts are local files.
    /// Every rule of [`Manifest::parse`] holds except the origin: each
    /// URL must be an absolute `file://` path ending in the pinned
    /// artifact's file name, so a different build stays unrepresentable
    /// and no https URL is accepted here at all.
    pub fn parse_local(text: &str) -> Result<Self, ManifestError> {
        Self::parse_from(text, Origin::Local)
    }

    fn parse_from(text: &str, origin: Origin) -> Result<Self, ManifestError> {
        let value: Value = serde_json::from_str(text)
            .map_err(|error| ManifestError::new(format!("not valid JSON: {error}")))?;
        let manifest = Self::from_value_in(&value, origin)?;
        let canonical = manifest.render();
        if canonical != text {
            let line = first_difference(&canonical, text);
            return Err(ManifestError::new(format!(
                "not in canonical form: first difference at line {line}"
            )));
        }
        Ok(manifest)
    }

    /// Validate a manifest tree and sort its entries.
    pub fn from_value(value: &Value) -> Result<Self, ManifestError> {
        Self::from_value_in(value, Origin::Pinned)
    }

    fn from_value_in(value: &Value, origin: Origin) -> Result<Self, ManifestError> {
        let top = object(value, "the manifest")?;
        exact_keys(top, &MANIFEST_KEYS, &MANIFEST_KEYS, "the manifest")?;
        match get(top, "schemaVersion").as_u64() {
            Some(SCHEMA_VERSION) => {}
            _ => {
                return Err(ManifestError::new(format!(
                    "schemaVersion is not {SCHEMA_VERSION}"
                )));
            }
        }
        let provenance = provenance(get(top, "provenance"))?;
        let Some(list) = get(top, "entries").as_array() else {
            return Err(ManifestError::new("entries is not an array"));
        };
        if list.is_empty() {
            return Err(ManifestError::new("entries is empty"));
        }
        let mut entries = list
            .iter()
            .enumerate()
            .map(|(index, value)| entry(index, value, origin))
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by(Entry::order);
        for pair in entries.windows(2) {
            if pair[0].order(&pair[1]) == Ordering::Equal {
                return Err(ManifestError::new(format!(
                    "duplicate entry {}",
                    pair[0].label()
                )));
            }
        }
        Ok(Self {
            provenance,
            entries,
            local: origin == Origin::Local,
        })
    }

    /// Whether this manifest came through [`Manifest::parse_local`].
    pub fn is_local(&self) -> bool {
        self.local
    }

    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The canonical text: two-space JSON, keys in schema order, entries
    /// sorted, one trailing newline.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schemaVersion\": {SCHEMA_VERSION},\n"));
        out.push_str("  \"provenance\": {\n");
        let last = self.provenance.fields.len().saturating_sub(1);
        for (index, (key, value)) in self.provenance.fields.iter().enumerate() {
            let comma = if index == last { "" } else { "," };
            out.push_str(&format!("    \"{key}\": {}{comma}\n", quoted(value)));
        }
        out.push_str("  },\n");
        out.push_str("  \"entries\": [\n");
        let last = self.entries.len().saturating_sub(1);
        for (index, entry) in self.entries.iter().enumerate() {
            let mut fields = vec![
                ("kind", quoted(entry.kind.spelling())),
                ("os", quoted(entry.os.spelling())),
                ("arch", quoted(entry.arch.spelling())),
                ("version", quoted(&entry.version)),
            ];
            if let Some(revision) = &entry.revision {
                fields.push(("revision", quoted(revision)));
            }
            fields.push(("url", quoted(&entry.url)));
            fields.push(("sha256", quoted(&entry.sha256)));
            fields.push(("size", entry.size.to_string()));
            if let Some(branding) = entry.branding {
                fields.push(("branding", quoted(branding.spelling())));
            }
            out.push_str("    {\n");
            let last_field = fields.len() - 1;
            for (at, (key, value)) in fields.iter().enumerate() {
                let comma = if at == last_field { "" } else { "," };
                out.push_str(&format!("      \"{key}\": {value}{comma}\n"));
            }
            out.push_str(if index == last { "    }\n" } else { "    },\n" });
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }
}

fn provenance(value: &Value) -> Result<Provenance, ManifestError> {
    let map = object(value, "provenance")?;
    exact_keys(map, &PROVENANCE_KEYS, &PROVENANCE_KEYS, "provenance")?;
    let mut fields = Vec::with_capacity(PROVENANCE_KEYS.len());
    for key in PROVENANCE_KEYS {
        let text = get(map, key)
            .as_str()
            .filter(|text| !text.trim().is_empty())
            .ok_or_else(|| {
                ManifestError::new(format!("provenance.{key} is not a non-empty string"))
            })?;
        fields.push((key, text.to_owned()));
    }
    let provenance = Provenance { fields };
    if !is_date(provenance.built()) {
        return Err(ManifestError::new(
            "provenance.built is not a YYYY-MM-DD date",
        ));
    }
    Ok(provenance)
}

fn entry(index: usize, value: &Value, origin: Origin) -> Result<Entry, ManifestError> {
    let at = format!("entry {index}");
    let map = object(value, &at)?;
    let required = ["kind", "os", "arch", "version", "url", "sha256", "size"];
    exact_keys(map, &required, &ENTRY_KEYS, &at)?;
    let text = |key: &str| {
        get(map, key)
            .as_str()
            .ok_or_else(|| ManifestError::at(&at, format!("{key} is not a string")))
    };
    let kind = text("kind")?;
    let kind = Kind::from_spelling(kind)
        .ok_or_else(|| ManifestError::at(&at, format!("unknown kind `{kind}`")))?;
    let os = text("os")?;
    let os = Os::from_spelling(os)
        .ok_or_else(|| ManifestError::at(&at, format!("unknown os `{os}`")))?;
    let arch = text("arch")?;
    let arch = Arch::from_spelling(arch)
        .ok_or_else(|| ManifestError::at(&at, format!("unknown arch `{arch}`")))?;
    let at = format!(
        "{at} ({} {} {})",
        kind.spelling(),
        os.spelling(),
        arch.spelling()
    );
    if matches!((kind, os), (Kind::Webkit, Os::Macos)) {
        return Err(ManifestError::at(
            &at,
            "no macos webkit build is pinned: playwright overrides the mac revision with \
             macOS-version-specific zips whose browserVersion publishes no recordable fact",
        ));
    }

    let version = text("version")?;
    if version.to_ascii_lowercase().contains("latest") {
        return Err(ManifestError::at(
            &at,
            format!("version `{version}` names no fixed release; `latest` is never a pin"),
        ));
    }
    let components = components(version).ok_or_else(|| {
        ManifestError::at(
            &at,
            format!("version `{version}` is not a dotted numeric release"),
        )
    })?;

    let revision = match (kind, map.get("revision")) {
        (kind, Some(Value::String(revision)))
            if kind.is_cft()
                && !revision.is_empty()
                && revision.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(revision.clone())
        }
        (kind, Some(_)) if kind.is_cft() => {
            return Err(ManifestError::at(&at, "revision is not a decimal string"));
        }
        (kind, None) if kind.is_cft() => {
            return Err(ManifestError::at(&at, "missing field `revision`"));
        }
        (_, Some(_)) => {
            return Err(ManifestError::at(
                &at,
                format!("a {} entry carries no revision", kind.spelling()),
            ));
        }
        (_, None) => None,
    };

    let url = text("url")?;
    if url.to_ascii_lowercase().contains("latest") {
        return Err(ManifestError::at(
            &at,
            format!("url `{url}` names no fixed release; `latest` is never a pin"),
        ));
    }
    let expected = artifact_url(kind, os, arch, version);
    match origin {
        Origin::Pinned => {
            if !url.starts_with("https://") {
                return Err(ManifestError::at(&at, format!("url `{url}` is not https")));
            }
            if url != expected {
                return Err(ManifestError::at(
                    &at,
                    format!("url `{url}` is not the pinned artifact URL `{expected}`"),
                ));
            }
        }
        Origin::Local => local_url(url, &expected).map_err(|why| ManifestError::at(&at, why))?,
    }

    let sha256 = text("sha256")?;
    if !(sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(ManifestError::at(
            &at,
            "sha256 is not 64 lower-case hex digits",
        ));
    }

    let size = match get(map, "size").as_u64() {
        Some(size) if size > 0 => size,
        _ => {
            return Err(ManifestError::at(
                &at,
                "size is not a positive integer byte count",
            ));
        }
    };

    let branding = match (kind, map.get("branding")) {
        (kind, Some(Value::String(word))) if kind.is_cft() => Some(
            Branding::from_spelling(word)
                .ok_or_else(|| ManifestError::at(&at, format!("unknown branding `{word}`")))?,
        ),
        (kind, Some(_)) if kind.is_cft() => {
            return Err(ManifestError::at(&at, "branding is not a string"));
        }
        (kind, None) if kind.is_cft() => {
            return Err(ManifestError::at(&at, "missing field `branding`"));
        }
        (_, Some(_)) => {
            return Err(ManifestError::at(
                &at,
                format!("a {} entry carries no branding", kind.spelling()),
            ));
        }
        (_, None) => None,
    };

    Ok(Entry {
        kind,
        os,
        arch,
        version: version.to_owned(),
        components,
        revision,
        url: url.to_owned(),
        sha256: sha256.to_owned(),
        size,
        branding,
    })
}

/// A local artifact URL: `file://` and an absolute, `..`-free path whose
/// file name equals the pinned artifact's.
fn local_url(url: &str, expected: &str) -> Result<(), String> {
    let Some(path) = url.strip_prefix("file://") else {
        return Err(format!("url `{url}` is not a file:// URL"));
    };
    let path = Path::new(path);
    let plain = path
        .components()
        .all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
    if !path.is_absolute() || !plain {
        return Err(format!("url `{url}` is not an absolute path without `..`"));
    }
    let name = expected.rsplit('/').next().unwrap_or(expected);
    if path.file_name().and_then(|n| n.to_str()) != Some(name) {
        return Err(format!(
            "url `{url}` does not name the pinned artifact `{name}`"
        ));
    }
    Ok(())
}

/// The local path of a `file://` URL that [`Manifest::parse_local`]
/// accepted; `None` for any other URL.
pub fn local_path(url: &str) -> Option<&Path> {
    url.strip_prefix("file://").map(Path::new)
}

/// A field's value, or null when absent; never a panicking index.
fn get<'a>(map: &'a Map<String, Value>, key: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    map.get(key).unwrap_or(&NULL)
}

fn object<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>, ManifestError> {
    value
        .as_object()
        .ok_or_else(|| ManifestError::new(format!("{what} is not an object")))
}

/// Every `required` key present, and no key outside `allowed`.
fn exact_keys(
    map: &Map<String, Value>,
    required: &[&str],
    allowed: &[&str],
    what: &str,
) -> Result<(), ManifestError> {
    let mut unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    unknown.sort_unstable();
    if let Some(key) = unknown.first() {
        return Err(ManifestError::at(what, format!("unknown field `{key}`")));
    }
    if let Some(key) = required.iter().find(|key| !map.contains_key(**key)) {
        return Err(ManifestError::at(what, format!("missing field `{key}`")));
    }
    Ok(())
}

/// The numeric components of a dotted release: at least two, each
/// decimal without a leading zero.
fn components(version: &str) -> Option<Vec<u64>> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    parts
        .into_iter()
        .map(|part| {
            let decimal = !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'));
            if decimal { part.parse().ok() } else { None }
        })
        .collect()
}

fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

fn quoted(text: &str) -> String {
    // Serializing a string cannot fail; the fallback is never taken and
    // would only make the canonical comparison fail closed.
    serde_json::to_string(text).unwrap_or_default()
}

/// The 1-based line where two texts first differ.
fn first_difference(left: &str, right: &str) -> usize {
    let mut lines = left.split('\n').zip(right.split('\n'));
    let common = lines.by_ref().take_while(|(a, b)| a == b).count();
    common + 1
}
