//! `INSTALL_INFO`: the versioned record each installed version carries.
//! Every field is present in every record; a field that does not apply
//! to the kind is null, never absent.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde_json::{Map, Value, json};
use webprobe_report::Code;

use crate::Failure;

pub(crate) const FILE: &str = "INSTALL_INFO";
const SCHEMA_VERSION: u64 = 1;
const MAX_BYTES: u64 = 64 << 10;

/// What an install records about one version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Info {
    pub(crate) kind: String,
    /// `full` for chromium, `headless-shell` for the shell kind; null
    /// for lightpanda, which has no variants.
    pub(crate) variant: Option<String>,
    pub(crate) version: String,
    pub(crate) revision: Option<String>,
    pub(crate) platform: String,
    pub(crate) url: String,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    /// The executable, relative to the version directory.
    pub(crate) binary: String,
    pub(crate) binary_sha256: String,
    pub(crate) installed_at_ms: u64,
    pub(crate) branding: Option<String>,
    pub(crate) policy_path: Option<String>,
    pub(crate) probe_output: String,
    pub(crate) probe_grant: String,
}

const KEYS: [&str; 16] = [
    "schemaVersion",
    "kind",
    "variant",
    "version",
    "revision",
    "platform",
    "url",
    "sha256",
    "size",
    "binary",
    "binary_sha256",
    "installed_at_ms",
    "branding",
    "policy_path",
    "probe_output",
    "probe_grant",
];

impl Info {
    fn to_value(&self) -> Value {
        json!({
            "schemaVersion": SCHEMA_VERSION,
            "kind": self.kind,
            "variant": self.variant,
            "version": self.version,
            "revision": self.revision,
            "platform": self.platform,
            "url": self.url,
            "sha256": self.sha256,
            "size": self.size,
            "binary": self.binary,
            "binary_sha256": self.binary_sha256,
            "installed_at_ms": self.installed_at_ms,
            "branding": self.branding,
            "policy_path": self.policy_path,
            "probe_output": self.probe_output,
            "probe_grant": self.probe_grant,
        })
    }

    /// Write the record into `dir` and sync it.
    pub(crate) fn write(&self, dir: &Path) -> Result<(), Failure> {
        let path = dir.join(FILE);
        let mut bytes = serde_json::to_vec_pretty(&self.to_value())
            .map_err(|error| Failure::infra(format!("browsers: {FILE}: {error}")))?;
        bytes.push(b'\n');
        let fail = |error: std::io::Error| {
            Failure::infra(format!("browsers: {}: {error}", path.display()))
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(fail)?;
        file.write_all(&bytes).map_err(fail)?;
        file.sync_all().map_err(fail)
    }

    /// Read the record in `dir`. A missing, oversized, unknown-version
    /// or incomplete record is `browser-install-unverifiable`.
    pub(crate) fn read(dir: &Path) -> Result<Self, Failure> {
        let path = dir.join(FILE);
        let bad = |why: String| {
            Failure::coded(
                Code::BrowserInstallUnverifiable,
                format!("{}: {why}", path.display()),
            )
        };
        let mut text = String::new();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| bad(error.to_string()))?;
        file.take(MAX_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|error| bad(error.to_string()))?;
        if text.len() as u64 > MAX_BYTES {
            return Err(bad(format!("larger than {MAX_BYTES} bytes")));
        }
        let value: Value = serde_json::from_str(&text).map_err(|error| bad(error.to_string()))?;
        let map = value
            .as_object()
            .ok_or_else(|| bad("not an object".to_owned()))?;
        if let Some(key) = map.keys().find(|key| !KEYS.contains(&key.as_str())) {
            return Err(bad(format!("unknown field `{key}`")));
        }
        if let Some(key) = KEYS.iter().find(|key| !map.contains_key(**key)) {
            return Err(bad(format!("missing field `{key}`")));
        }
        if map.get("schemaVersion").and_then(Value::as_u64) != Some(SCHEMA_VERSION) {
            return Err(bad(format!("schemaVersion is not {SCHEMA_VERSION}")));
        }
        let text_of = |key: &str| -> Result<String, Failure> {
            field(map, key)
                .as_str()
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| bad(format!("{key} is not a non-empty string")))
        };
        let optional = |key: &str| -> Result<Option<String>, Failure> {
            match field(map, key) {
                Value::Null => Ok(None),
                Value::String(text) if !text.is_empty() => Ok(Some(text.clone())),
                _ => Err(bad(format!("{key} is neither null nor a non-empty string"))),
            }
        };
        let number = |key: &str| -> Result<u64, Failure> {
            field(map, key)
                .as_u64()
                .ok_or_else(|| bad(format!("{key} is not a whole number")))
        };
        let info = Self {
            kind: text_of("kind")?,
            variant: optional("variant")?,
            version: text_of("version")?,
            revision: optional("revision")?,
            platform: text_of("platform")?,
            url: text_of("url")?,
            sha256: text_of("sha256")?,
            size: number("size")?,
            binary: text_of("binary")?,
            binary_sha256: text_of("binary_sha256")?,
            installed_at_ms: number("installed_at_ms")?,
            branding: optional("branding")?,
            policy_path: optional("policy_path")?,
            probe_output: text_of("probe_output")?,
            probe_grant: text_of("probe_grant")?,
        };
        let binary = Path::new(&info.binary);
        let plain = binary
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)));
        if binary.as_os_str().is_empty() || !plain {
            return Err(bad(format!(
                "binary `{}` is not a plain relative path",
                info.binary
            )));
        }
        Ok(info)
    }
}

fn field<'a>(map: &'a Map<String, Value>, key: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    map.get(key).unwrap_or(&NULL)
}

/// The sha256 of a file's bytes, read without following a final
/// symlink.
pub(crate) fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    use sha2::{Digest, Sha256};
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `path` is a regular, executable file (not a symlink).
pub(crate) fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Sync a directory so a rename or a new entry in it is durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), Failure> {
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|error| Failure::infra(format!("browsers: syncing {}: {error}", dir.display())))
}
