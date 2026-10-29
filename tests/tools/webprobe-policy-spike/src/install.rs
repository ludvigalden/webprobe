//! The managed full install the spike runs against, verified the way a
//! run verifies it, and the per-run policy directory beside it.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const POLICY_RUNS: &str = "policy-runs";
const POLICY_FILE: &str = "spike.json";
const INFO_MAX_BYTES: u64 = 64 * 1024;

pub(crate) struct Install {
    pub(crate) root: PathBuf,
    pub(crate) version_dir: PathBuf,
    pub(crate) binary: PathBuf,
    pub(crate) binary_sha256: String,
    pub(crate) branding: String,
    pub(crate) policy_path: PathBuf,
    pub(crate) inuse_lock: PathBuf,
    pub(crate) mtls_lock: PathBuf,
    /// Held for the spike's life: the version cannot be pruned under
    /// it, and a concurrent client-cert run of it refuses as busy.
    _locks: [File; 2],
}

impl Install {
    pub(crate) fn open(root: Option<PathBuf>) -> Result<Self, String> {
        let root = match root {
            Some(root) => root,
            None => default_root()?,
        };
        let kind = root.join("chromium");
        let current = kind.join("current");
        let version = fs::read_link(&current)
            .map_err(|e| format!("install-missing: {}: {e}", current.display()))?;
        let version = version
            .to_str()
            .filter(|v| !v.is_empty() && !v.contains('/') && !v.starts_with('.'))
            .ok_or_else(|| format!("{} names {version:?}, not a version", current.display()))?
            .to_owned();
        let version_dir = kind.join(&version);
        let inuse_lock = kind.join(format!("{version}.inuse.lock"));
        let inuse = lock(&inuse_lock, libc::LOCK_SH | libc::LOCK_NB)?;
        let mtls_lock = version_dir.join("mtls.lock");
        let mtls = lock(&mtls_lock, libc::LOCK_EX | libc::LOCK_NB)?;
        let info_path = version_dir.join("INSTALL_INFO");
        let mut text = String::new();
        File::open(&info_path)
            .and_then(|f| f.take(INFO_MAX_BYTES).read_to_string(&mut text))
            .map_err(|e| format!("{}: {e}", info_path.display()))?;
        let info: Value =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", info_path.display()))?;
        let field = |key: &str| {
            info.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}: no string {key}", info_path.display()))
        };
        if field("kind")? != "chromium" || field("version")? != version {
            return Err(format!(
                "{} does not record chromium {version}",
                info_path.display()
            ));
        }
        let binary = version_dir.join(field("binary")?);
        let binary_sha256 = field("binary_sha256")?.to_owned();
        let actual = sha256_file(&binary)?;
        if actual != binary_sha256 {
            return Err(format!(
                "{} hashes to {actual}, not the recorded {binary_sha256}",
                binary.display()
            ));
        }
        let policy_path = PathBuf::from(field("policy_path")?);
        if !policy_path.is_absolute() {
            return Err(format!(
                "policy_path {} is not absolute",
                policy_path.display()
            ));
        }
        Ok(Self {
            root,
            version_dir,
            binary,
            binary_sha256,
            branding: field("branding")?.to_owned(),
            policy_path,
            inuse_lock,
            mtls_lock,
            _locks: [inuse, mtls],
        })
    }

    /// The version directory's entries, sorted.
    pub(crate) fn leftovers(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.version_dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_else(|e| vec![format!("(unreadable: {e})")]);
        names.sort();
        names
    }
}

fn default_root() -> Result<PathBuf, String> {
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(root) = absolute("WEBPROBE_BROWSERS_HOME") {
        return Ok(root);
    }
    if let Some(data) = absolute("XDG_DATA_HOME") {
        return Ok(data.join("webprobe/browsers"));
    }
    absolute("HOME")
        .map(|home| home.join(".local/share/webprobe/browsers"))
        .ok_or_else(|| "no install root: set --install-root or HOME".to_owned())
}

/// Opens (creating, never following) and flocks a lock file. The file
/// is never unlinked.
fn lock(path: &Path, operation: libc::c_int) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return Err(format!(
            "lock-busy: {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// `<version>/policy-runs/<grant>/managed/`, each level created
/// exclusively at mode 0700.
pub(crate) struct PolicyRun {
    runs: PathBuf,
    run: PathBuf,
    pub(crate) managed: PathBuf,
}

/// The ancestor a shadow tree is bound over: the nearest existing
/// directory above the read path.
fn existing_ancestor(path: &Path) -> Result<&Path, String> {
    path.ancestors()
        .skip(1)
        .find(|a| a.is_dir())
        .ok_or_else(|| format!("{} has no existing ancestor", path.display()))
}

impl PolicyRun {
    pub(crate) fn create(install: &Install, id: &str) -> Result<Self, String> {
        let runs = install.version_dir.join(POLICY_RUNS);
        match fs::symlink_metadata(&runs) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Err(format!("{} is not a directory", runs.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_dir(&runs)?,
            Err(e) => return Err(format!("{}: {e}", runs.display())),
        }
        let run = runs.join(id);
        create_dir(&run)?;
        let managed = run.join("managed");
        if let Err(why) = create_dir(&managed) {
            let _ = fs::remove_dir(&run);
            return Err(why);
        }
        Ok(Self { runs, run, managed })
    }

    /// A per-run stand-in for the read path's nearest existing ancestor,
    /// for a read path that does not exist on the host: it holds the
    /// read path as an empty directory for the policy dir to be bound
    /// over. Returns the ancestor
    /// and the tree to bind over it. Entries the ancestor already has
    /// are recreated as empty directories, so nothing under it is read
    /// from or written to the host.
    pub(crate) fn shadow(&self, read_path: &Path) -> Result<(PathBuf, PathBuf), String> {
        let over = existing_ancestor(read_path)?.to_path_buf();
        let tree = self.run.join("shadow");
        create_dir(&tree)?;
        let below = read_path
            .strip_prefix(&over)
            .map_err(|e| format!("{}: {e}", read_path.display()))?;
        let mut at = tree.clone();
        for part in below.components() {
            at.push(part);
            create_dir(&at)?;
        }
        for entry in fs::read_dir(&over).map_err(|e| format!("{}: {e}", over.display()))? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let mirror = tree.join(&name);
            if !mirror.exists() {
                create_dir(&mirror)?;
            }
        }
        Ok((over, tree))
    }

    pub(crate) fn file(&self) -> PathBuf {
        self.managed.join(POLICY_FILE)
    }

    /// Writes the auto-select policy for `origin` and returns its text.
    pub(crate) fn write(&self, origin: &str) -> Result<String, String> {
        let inner = serde_json::json!({ "pattern": origin, "filter": {} }).to_string();
        let text = serde_json::json!({ "AutoSelectCertificateForUrls": [inner] }).to_string();
        let path = self.file();
        fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(text)
    }

    /// Removes the run directory, then `policy-runs/` once empty.
    pub(crate) fn remove(self) -> Result<(), String> {
        fs::remove_dir_all(&self.run).map_err(|e| format!("{}: {e}", self.run.display()))?;
        match fs::remove_dir(&self.runs) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOTEMPTY) => Ok(()),
            Err(e) => Err(format!("{}: {e}", self.runs.display())),
        }
    }
}

fn create_dir(path: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(0o700)))
        .map_err(|e| format!("policy-write-refused: {}: {e}", path.display()))
}
