//! Per-run managed policy realization (rung 1): as uid 0, the browser
//! reads the per-run policy over the install's recorded path inside a
//! private mount namespace, so `/etc` is never written; a caller not
//! root keeps refusing by name.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use webprobe_plan::{ClientCertRecord, ForcedExtensionRecord};
use webprobe_report::Code;

use super::resolve::Resolved;
use crate::Failure;
use crate::interrupt::{self, Shared};

/// The per-install lock that serializes policy runs of one version;
/// never unlinked.
pub(crate) const LOCK: &str = "mtls.lock";
/// Where each run's policy directory lives inside the version.
pub(crate) const RUNS: &str = "policy-runs";
/// The directory a browser reads managed policy from.
const MANAGED: &str = "managed";
/// The name the per-run policy file carries inside `managed`.
const POLICY_FILE: &str = "webprobe.json";
/// The NSS tools provisioning needs, and the packages that carry them.
const TOOLS: &[(&str, &str)] = &[
    ("certutil", "libnss3-tools"),
    ("pk12util", "libnss3-tools"),
    ("openssl", "openssl"),
];

/// The kernel switch that keeps a non-root process from creating the
/// private mount namespace a per-run policy view needs.
pub(crate) const USERNS_SYSCTL: &str = "kernel.apparmor_restrict_unprivileged_userns";
const USERNS_SYSCTL_PATH: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// One run's realized policy: the install's lock held for the run, the
/// per-run policy dir with its file written, and the mounts the
/// launch carries. Dropping it removes the per-run dir (and
/// `policy-runs` once empty) and releases the lock; the launch's
/// private namespace ends with the browser, so no mount outlives it.
pub(crate) struct Realized {
    _lock: File,
    version_dir: PathBuf,
    run_dir: PathBuf,
    shared: Shared,
    /// Bind mounts, source over target, for the launch's child.
    pub(crate) binds: Vec<(PathBuf, PathBuf)>,
}

/// Realize the per-run policy for `resolved` or stop by name. The
/// install lock is held until the returned [`Realized`] drops; the
/// client certificates are provisioned into the run's own browser home,
/// which is staged for the run's teardown. A failed step removes every
/// half-built piece before the refusal.
pub(crate) fn prepare(
    resolved: &Resolved,
    runid: &str,
    shared: &Shared,
    records: &[ClientCertRecord],
    forced: Option<&ForcedExtensionRecord>,
    root: &Path,
) -> Result<Realized, Failure> {
    let refused = |why: String| Failure::coded(Code::PolicyWriteRefused, why);
    let (Some(version_dir), Some(policy_path)) = (&resolved.version_dir, &resolved.policy_path)
    else {
        return Err(refused(match resolved.version_dir {
            None => format!(
                "a client certificate needs a managed install to hold its per-run policy; {}, \
                 so nothing is launched",
                not_managed(resolved)
            ),
            Some(_) => "the install records no policy path, so a per-run policy has nowhere \
                        to be read from; nothing is launched"
                .to_owned(),
        }));
    };
    if !Path::new(policy_path).is_absolute() {
        return Err(refused(format!(
            "the install records the policy path `{policy_path}`, which is not absolute; \
             nothing is launched"
        )));
    }
    let lock = take_lock(&version_dir.join(LOCK))?;
    if unprivileged() {
        return Err(refused(format!(
            "a non-root caller cannot give the browser a private view of {policy_path}: a \
             private mount namespace needs root on this host ({USERNS_SYSCTL}={}); nothing is \
             written there and nothing is launched",
            userns_setting()
        )));
    }
    let run_dir = create(version_dir, runid, shared)?;
    let outcome = (|| -> Result<Vec<(PathBuf, PathBuf)>, Failure> {
        write_policy(&run_dir, records, forced)?;
        if !records.is_empty() {
            provision(shared, runid, records, root)?;
        }
        binds_for(&run_dir, policy_path)
    })();
    match outcome {
        Ok(binds) => Ok(Realized {
            _lock: lock,
            version_dir: version_dir.clone(),
            run_dir,
            shared: shared.clone(),
            binds,
        }),
        Err(failure) => {
            let _ = remove(version_dir, &run_dir, shared);
            Err(failure)
        }
    }
}

/// Why a resolved build that is not a managed install holds no per-run
/// policy: an override is the caller's file, and a served build is
/// relmap's store entry, which webprobe never writes into.
pub(crate) fn not_managed(resolved: &Resolved) -> &'static str {
    match resolved.source {
        super::resolve::Source::Served => {
            "a build relmap serves has none: its store entry is checked on every serve and \
             never written by webprobe"
        }
        _ => "a browser override has none",
    }
}

impl Drop for Realized {
    fn drop(&mut self) {
        let _ = remove(&self.version_dir, &self.run_dir, &self.shared);
    }
}

/// The bind mounts the run's browser launch carries: the per-run
/// `managed` dir over the read path, and — when the host has none — a
/// per-run shadow tree over the read path's nearest existing ancestor,
/// inside the namespace only.
fn binds_for(run_dir: &Path, policy_path: &str) -> Result<Vec<(PathBuf, PathBuf)>, Failure> {
    let refused = |why: String| Failure::coded(Code::PolicyWriteRefused, why);
    let target = Path::new(policy_path);
    let managed = run_dir.join(MANAGED);
    if target.is_dir() {
        return Ok(vec![(managed, target.to_path_buf())]);
    }
    let Some(over) = target
        .ancestors()
        .skip(1)
        .find(|ancestor| ancestor.is_dir())
        .map(Path::to_path_buf)
    else {
        return Err(refused(format!(
            "{policy_path} has no existing ancestor to carry a per-run shadow of it; nothing \
             is launched"
        )));
    };
    let shadow = run_dir.join("shadow");
    make(&shadow).map_err(|error| refused(format!("{}: {error}", shadow.display())))?;
    let below = target
        .strip_prefix(&over)
        .map_err(|error| refused(format!("{policy_path}: {error}")))?;
    let mut at = shadow.clone();
    for part in below.components() {
        at.push(part);
        make(&at).map_err(|error| refused(format!("{}: {error}", at.display())))?;
    }
    // The ancestor's own entries are mirrored as empty directories, so
    // nothing under it is read from or written to the host.
    let entries =
        fs::read_dir(&over).map_err(|error| refused(format!("{}: {error}", over.display())))?;
    for entry in entries {
        let entry = entry.map_err(|error| refused(format!("{}: {error}", over.display())))?;
        let mirror = shadow.join(entry.file_name());
        if !mirror.exists() {
            make(&mirror).map_err(|error| refused(format!("{}: {error}", mirror.display())))?;
        }
    }
    Ok(vec![(shadow, over), (managed, target.to_path_buf())])
}

/// Write the per-run policy file: `AutoSelectCertificateForUrls` for
/// the client certificates and `ExtensionInstallForcelist` for a forced
/// extension, one file, both keys when both are named.
fn write_policy(
    run_dir: &Path,
    records: &[ClientCertRecord],
    forced: Option<&ForcedExtensionRecord>,
) -> Result<(), Failure> {
    let refused = |why: String| Failure::coded(Code::PolicyWriteRefused, why);
    let mut policy = serde_json::Map::new();
    if !records.is_empty() {
        let selects: Vec<String> = records
            .iter()
            .map(|record| serde_json::json!({ "pattern": record.origin, "filter": {} }).to_string())
            .collect();
        policy.insert(
            "AutoSelectCertificateForUrls".to_owned(),
            serde_json::Value::Array(selects.into_iter().map(serde_json::Value::String).collect()),
        );
    }
    if let Some(forced) = forced {
        policy.insert(
            "ExtensionInstallForcelist".to_owned(),
            serde_json::json!([format!("{};{}", forced.id, forced.update_url)]),
        );
    }
    let path = run_dir.join(MANAGED).join(POLICY_FILE);
    let text = serde_json::Value::Object(policy).to_string();
    fs::write(&path, text.as_bytes())
        .map_err(|error| refused(format!("{}: {error}; nothing is launched", path.display())))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
        .map_err(|error| refused(format!("{}: {error}; nothing is launched", path.display())))?;
    Ok(())
}

/// Provision the run's client certificates into an NSS database under
/// the run's own browser home, the tree the launch stages and removes
/// with the run. A failed step removes the half-built tree first.
fn provision(
    shared: &Shared,
    runid: &str,
    records: &[ClientCertRecord],
    root: &Path,
) -> Result<(), Failure> {
    let tools = tools()?;
    for record in records {
        if record
            .passphrase
            .as_deref()
            .is_some_and(|word| word.contains("${"))
        {
            return Err(Failure::coded(
                Code::PolicyWriteRefused,
                "a `client-cert` passphrase is interpolated, but provisioning runs before any \
                 value is bound; nothing is launched"
                    .to_owned(),
            ));
        }
    }
    // The per-run browser tree, staged like the launch's own so a
    // signal removes it too; only its `home` is ever written.
    let tree = crate::input::state_home()?
        .join("webprobe")
        .join("profiles")
        .join(runid);
    let home = tree.join("home");
    let cleanup = |tree: &Path| {
        let removed = fs::remove_dir_all(tree);
        interrupt::lock(shared).staged.retain(|dir| dir != tree);
        removed
    };
    let nssdb = home.join(".pki").join("nssdb");
    if let Err(error) = DirBuilder::new().recursive(true).mode(0o700).create(&nssdb) {
        return Err(Failure::coded(
            Code::PolicyWriteRefused,
            format!("{}: {error}; nothing is launched", nssdb.display()),
        ));
    }
    interrupt::lock(shared).staged.push(tree.clone());
    let db = format!("sql:{}", nssdb.display());
    let outcome = (|| -> Result<(), Failure> {
        run(
            &tools,
            &home,
            &["certutil", "-N", "-d", &db, "--empty-password"],
            &[],
        )?;
        for (at, record) in records.iter().enumerate() {
            if let Some(ca) = &record.ca_file {
                let ca = root.join(ca);
                if !ca.is_file() {
                    return Err(provision_failed(
                        &home,
                        format!("{} is not a file under the document root", ca.display()),
                    ));
                }
                let nickname = format!("webprobe-ca-{at}");
                run(
                    &tools,
                    &home,
                    &[
                        "certutil",
                        "-A",
                        "-t",
                        "CT,C,C",
                        "-n",
                        &nickname,
                        "-i",
                        &ca.to_string_lossy(),
                        "-d",
                        &db,
                    ],
                    &[],
                )?;
            }
            let cert = root.join(&record.cert_file);
            let key = root.join(&record.key_file);
            for file in [&cert, &key] {
                if !file.is_file() {
                    return Err(provision_failed(
                        &home,
                        format!("{} is not a file under the document root", file.display()),
                    ));
                }
            }
            // The p12 hop: an empty-password p12 is imported straight;
            // a passphrase-carrying key is decrypted through `env:VAR`,
            // so the passphrase never rides a command line.
            let p12 = home.join("client.p12");
            let nickname = format!("webprobe-client-{at}");
            let passphrase = record.passphrase.as_deref().unwrap_or("");
            let env = if record.passphrase.is_some() {
                vec![("WEBPROBE_CERT_PASSPHRASE".to_owned(), passphrase.to_owned())]
            } else {
                Vec::new()
            };
            let cert_text = cert.to_string_lossy().into_owned();
            let key_text = key.to_string_lossy().into_owned();
            let p12_text = p12.to_string_lossy().into_owned();
            let mut export_args: Vec<&str> = vec![
                "openssl", "pkcs12", "-export", "-in", &cert_text, "-inkey", &key_text, "-name",
                &nickname, "-passout", "pass:", "-out", &p12_text,
            ];
            if record.passphrase.is_some() {
                let at = export_args.len() - 4;
                export_args.insert(at, "-passin");
                export_args.insert(at + 1, "env:WEBPROBE_CERT_PASSPHRASE");
            }
            run(&tools, &home, &export_args, &env)?;
            run(
                &tools,
                &home,
                &[
                    "pk12util",
                    "-i",
                    &p12.to_string_lossy(),
                    "-d",
                    &db,
                    "-K",
                    "",
                    "-W",
                    "",
                ],
                &[],
            )?;
        }
        Ok(())
    })();
    if outcome.is_err() {
        // The tree goes away whatever the imports did; a failure names
        // the step, and no half-built home is left behind.
        if let Err(error) = cleanup(&tree) {
            return Err(Failure::coded(
                Code::PolicyWriteRefused,
                format!("removing {}: {error}; nothing is launched", tree.display()),
            ));
        }
    }
    outcome
}

/// The failure of one provisioning step: the half-built scratch is
/// already gone by the time the message is built, and the refusal names
/// the step.
fn provision_failed(home: &Path, why: String) -> Failure {
    Failure::coded(
        Code::PolicyWriteRefused,
        format!(
            "nss provisioning into {} failed: {why}; the half-built home was removed and \
             nothing is launched",
            home.display()
        ),
    )
}

/// The tools on PATH, by name; the missing ones and their packages are
/// named in the refusal.
fn tools() -> Result<[PathBuf; 3], Failure> {
    let mut found = [PathBuf::new(), PathBuf::new(), PathBuf::new()];
    let missing: Vec<&str> = TOOLS
        .iter()
        .enumerate()
        .filter(|(at, (tool, _))| match which(tool) {
            Some(path) => {
                found[*at] = path;
                false
            }
            None => true,
        })
        .map(|(_, (tool, _))| *tool)
        .collect();
    if missing.is_empty() {
        return Ok(found);
    }
    let mut packages: Vec<&str> = TOOLS
        .iter()
        .filter(|(tool, _)| missing.contains(tool))
        .map(|(_, package)| *package)
        .collect();
    packages.sort_unstable();
    packages.dedup();
    Err(Failure::coded(
        Code::NssToolsMissing,
        format!(
            "the NSS tools {} are missing from PATH (packages {}), so the client certificate \
             cannot be provisioned; nothing is launched",
            missing.join(", "),
            packages.join(", ")
        ),
    ))
}

/// The first executable `tool` on PATH.
fn which(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(tool))
        .find(|candidate| candidate.is_file())
}

/// One provisioning command, inside the browser home it builds. A
/// nonzero exit or a spawn failure is the named provisioning failure;
/// `env` carries a passphrase, never argv.
fn run(
    tools: &[PathBuf; 3],
    home: &Path,
    argv: &[&str],
    env: &[(String, String)],
) -> Result<(), Failure> {
    let (tool, rest) = (argv[0], &argv[1..]);
    let binary = match tool {
        "certutil" => &tools[0],
        "pk12util" => &tools[1],
        _ => &tools[2],
    };
    // Started through the lease, so it takes the default signal mask.
    let mut command = webprobe_lease::launch_tool(binary);
    command.args(rest).current_dir(home);
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|error| provision_failed(home, format!("{} {tool}: {error}", binary.display())))?;
    if output.status.success() {
        return Ok(());
    }
    Err(provision_failed(
        home,
        format!(
            "{} {tool} exited with {}: {}",
            binary.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    ))
}

/// Take the install's client-certificate lock without waiting.
fn take_lock(path: &Path) -> Result<File, Failure> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            Failure::coded(
                Code::PolicyWriteRefused,
                format!("{}: {error}; nothing is launched", path.display()),
            )
        })?;
    // SAFETY: a valid open descriptor and a constant operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(file);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(Failure::coded(
            Code::MtlsInstallBusy,
            format!(
                "{} is held by another policy run of this install; nothing is launched",
                path.display()
            ),
        ));
    }
    Err(Failure::coded(
        Code::PolicyWriteRefused,
        format!("locking {}: {error}; nothing is launched", path.display()),
    ))
}

/// Create `<version>/policy-runs/<runid>/managed/`, each new level
/// exclusively and private. A path already standing where the run's
/// own directory goes is refused, never reused.
fn create(version_dir: &Path, runid: &str, shared: &Shared) -> Result<PathBuf, Failure> {
    let refused = |path: &Path, why: String| {
        Failure::coded(
            Code::PolicyWriteRefused,
            format!(
                "{}: {why}; the per-run policy directory is never reused, and nothing is \
                 launched",
                path.display()
            ),
        )
    };
    let runs = version_dir.join(RUNS);
    match make(&runs) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            match fs::symlink_metadata(&runs) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(refused(
                        &runs,
                        "a path that is no directory stands here".to_owned(),
                    ));
                }
                Err(error) => return Err(refused(&runs, error.to_string())),
            }
        }
        Err(error) => return Err(refused(&runs, error.to_string())),
    }
    let run_dir = runs.join(runid);
    make(&run_dir).map_err(|error| refused(&run_dir, error.to_string()))?;
    // Ours from here: a signal removes it with the run's other staging.
    interrupt::lock(shared).staged.push(run_dir.clone());
    let managed = run_dir.join(MANAGED);
    if let Err(error) = make(&managed) {
        let failure = refused(&managed, error.to_string());
        let _ = remove(version_dir, &run_dir, shared);
        return Err(failure);
    }
    Ok(run_dir)
}

/// One directory, created only if absent, mode 0700 whatever the umask.
fn make(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Remove the run's own policy directory, then `policy-runs` if that
/// left it empty.
fn remove(version_dir: &Path, run_dir: &Path, shared: &Shared) -> Result<(), String> {
    let removed = fs::remove_dir_all(run_dir);
    interrupt::lock(shared).staged.retain(|dir| dir != run_dir);
    removed.map_err(|error| format!("removing {}: {error}", run_dir.display()))?;
    match fs::remove_dir(version_dir.join(RUNS)) {
        Err(error) if error.kind() != io::ErrorKind::DirectoryNotEmpty => Err(format!(
            "removing {}: {error}",
            version_dir.join(RUNS).display()
        )),
        _ => Ok(()),
    }
}

fn unprivileged() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() != 0 }
}

/// The switch's value as the kernel reports it, or why it cannot be read.
pub(crate) fn userns_setting() -> String {
    match fs::read_to_string(USERNS_SYSCTL_PATH) {
        Ok(value) => value.trim().to_owned(),
        Err(error) => format!("unreadable: {error}"),
    }
}
