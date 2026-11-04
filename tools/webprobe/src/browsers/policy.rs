//! Per-run managed policy for a client-certificate run: the browser
//! reads policy only from a machine-wide path that is never written, so
//! every such run is refused. The certificate is provisioned first.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use webprobe_plan::ClientCertRecord;
use webprobe_report::Code;

use super::resolve::Resolved;
use crate::Failure;
use crate::interrupt::{self, Shared};

/// The per-install lock that serializes client-certificate runs of one
/// version; never unlinked.
pub(crate) const LOCK: &str = "mtls.lock";
/// Where each run's policy directory lives inside the version.
pub(crate) const RUNS: &str = "policy-runs";
/// The directory a browser reads managed policy from.
const MANAGED: &str = "managed";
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

/// Prepare the per-run policy for `resolved` and stop by name. The
/// install lock is taken first and released on return; the per-run
/// directory is created exclusively and removed again; the client
/// certificate is provisioned into the run's own browser home, which is
/// removed with it. Always a refusal.
pub(crate) fn prepare(
    resolved: &Resolved,
    runid: &str,
    shared: &Shared,
    records: &[ClientCertRecord],
    root: &Path,
) -> Failure {
    let refused = |why: String| Failure::coded(Code::PolicyWriteRefused, why);
    let (Some(version_dir), Some(policy_path)) = (&resolved.version_dir, &resolved.policy_path)
    else {
        return refused(match resolved.version_dir {
            None => "a client certificate needs a managed install to hold its per-run policy; \
                     a browser override has none, so nothing is launched"
                .to_owned(),
            Some(_) => "the install records no policy path, so a per-run policy has nowhere \
                        to be read from; nothing is launched"
                .to_owned(),
        });
    };
    if !Path::new(policy_path).is_absolute() {
        return refused(format!(
            "the install records the policy path `{policy_path}`, which is not absolute; \
             nothing is launched"
        ));
    }
    let _lock = match take_lock(&version_dir.join(LOCK)) {
        Ok(lock) => lock,
        Err(failure) => return failure,
    };
    let run_dir = match create(version_dir, runid, shared) {
        Ok(dir) => dir,
        Err(failure) => return failure,
    };
    let provisioned = provision(shared, runid, records, root);
    let removed = remove(version_dir, &run_dir, shared);
    let reason = if unprivileged() {
        format!(
            "a non-root caller cannot give the browser a private view of {policy_path}: a \
             private mount namespace needs root on this host ({USERNS_SYSCTL}={}); nothing is \
             written there and nothing is launched",
            userns_setting()
        )
    } else {
        format!(
            "the browser reads managed policy only from {policy_path}, which is never written; \
             policy realization awaits the ladder decision on how a per-run policy becomes \
             visible there, so nothing is launched"
        )
    };
    match provisioned {
        Ok(note) => match removed {
            Ok(()) => refused(format!("{reason}; {note}")),
            Err(why) => refused(format!("{reason}; {note}; and {why}")),
        },
        Err(failure) => match removed {
            Ok(()) => failure,
            Err(why) => Failure::coded(
                Code::PolicyWriteRefused,
                format!("{why}; nothing is launched"),
            ),
        },
    }
}

/// Provision the run's client certificates into an NSS database under
/// the run's own browser home. The home is removed again on every way
/// out; a failed step leaves no half-built scratch behind.
fn provision(
    shared: &Shared,
    runid: &str,
    records: &[ClientCertRecord],
    root: &Path,
) -> Result<String, Failure> {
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
    let mut imported = Vec::new();
    let outcome = (|| -> Result<(), Failure> {
        run(
            &tools,
            &home,
            &["certutil", "-N", "-d", &db, "--empty-password"],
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
            if record.passphrase.is_some() {
                return Err(Failure::coded(
                    Code::PolicyWriteRefused,
                    "a `client-cert` passphrase needs the policy-realization leg, whose \
                     importer can carry one without putting it on a command line; nothing is \
                     launched"
                        .to_owned(),
                ));
            }
            let p12 = home.join("client.p12");
            let nickname = format!("webprobe-client-{at}");
            run(
                &tools,
                &home,
                &[
                    "openssl",
                    "pkcs12",
                    "-export",
                    "-in",
                    &cert.to_string_lossy(),
                    "-inkey",
                    &key.to_string_lossy(),
                    "-name",
                    &nickname,
                    "-passout",
                    "pass:",
                    "-out",
                    &p12.to_string_lossy(),
                ],
            )?;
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
            )?;
            imported.push(record.origin.clone());
        }
        Ok(())
    })();
    // The tree goes away whatever the imports did; a failure names it.
    if let Err(error) = cleanup(&tree) {
        let why = format!("removing {}: {error}", tree.display());
        return match outcome {
            Ok(()) => Err(Failure::coded(
                Code::PolicyWriteRefused,
                format!("{why}; nothing is launched"),
            )),
            Err(failure) => Err(failure),
        };
    }
    outcome.map(|()| {
        if imported.is_empty() {
            "no client certificate was written to provision".to_owned()
        } else {
            format!(
                "nss provisioning imported the client certificate of {} into the per-run home, \
                 which is removed again with this refusal",
                imported.join(", ")
            )
        }
    })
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
/// nonzero exit or a spawn failure is the named provisioning failure.
fn run(tools: &[PathBuf; 3], home: &Path, argv: &[&str]) -> Result<(), Failure> {
    let (tool, rest) = (argv[0], &argv[1..]);
    let binary = match tool {
        "certutil" => &tools[0],
        "pk12util" => &tools[1],
        _ => &tools[2],
    };
    let output = Command::new(binary)
        .args(rest)
        .current_dir(home)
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
                "{} is held by another client-certificate run of this install; nothing is \
                 launched",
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
