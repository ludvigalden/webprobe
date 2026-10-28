//! The location chain: override validity, the injected default chain,
//! network refusal, real statfs, CWD independence, unwritable roots.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use webprobe_lease::{
    Candidates, FENCE, FsKind, FsProbe, ISSUED_IDS, Layout, NEXT_TICKET, SeamProbe, StatfsProbe,
    USAGE_HISTORY, locate_with,
};

use crate::{Report, Scratch, child, euid};

const NOBODY: u32 = 65534;

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let base = scratch.dir.join("locate");
    fs::create_dir_all(&base).expect("the locate scratch directory");
    let local = SeamProbe::new(FsKind::Local);

    report.check("override-relative", override_refused("relative/ledger"));
    report.check("override-dot", override_refused("."));
    report.check("override-empty", override_refused(""));
    report.check("override-env-relative", override_env_relative(&base));
    report.check("override-created", override_created(&base, &local));
    report.check("layout-idempotent", layout_idempotent(&base, &local));
    report.check("override-network", override_network(&base));
    report.check("override-not-dir", override_not_dir(&base, &local));
    report.check("override-symlink", override_symlink(&base, &local));
    report.check("override-no-sticky", override_no_sticky(&base, &local));
    report.check("override-shared-flat", override_shared_flat(&base, &local));
    report.check("flat-with-subdirs", flat_with_subdirs(&base, &local));
    report.check("chain-run-created", chain_run_created(&base, &local));
    report.check(
        "chain-run-cannot-exist",
        chain_run_cannot_exist(&base, &local),
    );
    report.check("chain-run-network-no-fallthrough", chain_run_network(&base));
    report.check(
        "chain-run-not-dir-no-fallthrough",
        chain_run_not_dir(&base, &local),
    );
    report.check("chain-tmp-network", chain_tmp_network(&base));
    report.check(
        "chain-both-roots-unusable",
        chain_both_unusable(&base, &local),
    );
    report.check("chain-defaults", chain_defaults());
    report.check("statfs-local-tmpfs-pair", statfs_pair(&base));
    report.check("cwd-independent", cwd_independent(&base));
    report.check("invalid-id", invalid_id(&base, &local));
    if euid() == 0 {
        let bin = nobody_binary(&base);
        report.check("unwritable-root-nonroot", unwritable_root(&base, &bin));
        report.check(
            "chain-nonroot-fallthrough",
            nonroot_fallthrough(&base, &bin),
        );
    } else {
        report.elide(
            "unwritable-root-nonroot",
            "needs uid 0 to run a second, unprivileged user",
        );
        report.elide(
            "chain-nonroot-fallthrough",
            "needs uid 0 to run a second, unprivileged user",
        );
    }
}

fn override_only(root: &str) -> Candidates {
    Candidates {
        override_env: Some(root.to_string()),
        run_root: None,
        tmp_root: PathBuf::from("/nonexistent-webprobe-fixture/never-used"),
    }
}

fn chain(run: Option<PathBuf>, tmp: PathBuf) -> Candidates {
    Candidates {
        override_env: None,
        run_root: run,
        tmp_root: tmp,
    }
}

fn expect_code<T>(result: Result<T, webprobe_lease::Error>, code: &str) -> Result<String, String> {
    match result {
        Ok(_) => Err(format!("expected {code}, got a ledger")),
        Err(e) if e.code() == code => Ok(e.to_string()),
        Err(e) => Err(format!("expected {code}, got {e}")),
    }
}

fn override_refused(value: &str) -> Result<(), String> {
    expect_code(
        locate_with(&override_only(value), &SeamProbe::new(FsKind::Local)),
        "ledger-override-invalid",
    )
    .map(drop)
}

/// The real env-driven `locate()` in a child: a relative override is
/// refused, and neither real default root is consulted.
fn override_env_relative(base: &Path) -> Result<(), String> {
    let cwd = base.join("env-rel-cwd");
    fs::create_dir_all(&cwd).map_err(|e| e.to_string())?;
    let out = child(&["__locate"], &[("WEBPROBE_LEDGER", "ledger")], Some(&cwd));
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.starts_with("err ledger-override-invalid") {
        return Err(format!("child said {stdout:?}"));
    }
    if cwd.join("ledger").exists() {
        return Err("the relative override was created under the CWD".to_string());
    }
    Ok(())
}

fn layout_files(root: &Path, layout: Layout) -> Result<(), String> {
    for name in [FENCE, NEXT_TICKET, ISSUED_IDS, USAGE_HISTORY] {
        let md = fs::symlink_metadata(root.join(name)).map_err(|e| format!("{name}: {e}"))?;
        if !md.is_file() {
            return Err(format!("{name} is not a regular file"));
        }
    }
    for dir in ["tickets", "grants", "learn"] {
        let present = root.join(dir).is_dir();
        match layout {
            Layout::Nested if !present => return Err(format!("{dir}/ missing")),
            Layout::Flat if present => return Err(format!("{dir}/ present in a flat ledger")),
            _ => {}
        }
    }
    Ok(())
}

fn override_created(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("override-created");
    let ledger = locate_with(&override_only(root.to_str().unwrap_or_default()), probe)
        .map_err(|e| e.to_string())?;
    if ledger.root() != root {
        return Err(format!("root {}", ledger.root().display()));
    }
    if ledger.layout() != Layout::Nested {
        return Err("a private override must be nested".to_string());
    }
    let mode = fs::metadata(&root).map_err(|e| e.to_string())?.mode() & 0o7777;
    if mode != 0o700 {
        return Err(format!("a created override must be 0700, got {mode:o}"));
    }
    layout_files(&root, Layout::Nested)
}

fn snapshot(root: &Path) -> Vec<(String, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            if md.is_dir() {
                stack.push(path.clone());
            }
            let bytes = if md.is_file() {
                fs::read(&path).unwrap_or_default()
            } else {
                Vec::new()
            };
            out.push((path.display().to_string(), md.ino(), bytes));
        }
    }
    out.sort();
    out
}

/// Laying out an existing ledger twice changes no file: same inodes,
/// same bytes.
fn layout_idempotent(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("idempotent");
    let candidates = override_only(root.to_str().unwrap_or_default());
    locate_with(&candidates, probe).map_err(|e| e.to_string())?;
    let first = snapshot(&root);
    locate_with(&candidates, probe).map_err(|e| e.to_string())?;
    locate_with(&candidates, probe).map_err(|e| e.to_string())?;
    let again = snapshot(&root);
    if first.is_empty() || first != again {
        return Err("a second layout changed the ledger".to_string());
    }
    Ok(())
}

fn override_network(base: &Path) -> Result<(), String> {
    let root = base.join("override-network");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let probe = SeamProbe::new(FsKind::Local).map(&root, FsKind::Network);
    let why = expect_code(
        locate_with(&override_only(root.to_str().unwrap_or_default()), &probe),
        "ledger-unusable",
    )?;
    if !why.contains("network") {
        return Err(format!("the refusal does not name the network: {why}"));
    }
    // Refused before any file is laid out.
    if root.join(FENCE).exists() {
        return Err("a fence was created on a refused root".to_string());
    }
    Ok(())
}

fn override_not_dir(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("override-file");
    fs::write(&root, b"").map_err(|e| e.to_string())?;
    expect_code(
        locate_with(&override_only(root.to_str().unwrap_or_default()), probe),
        "ledger-unusable",
    )
    .map(drop)
}

fn override_symlink(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let target = base.join("symlink-target");
    fs::create_dir_all(&target).map_err(|e| e.to_string())?;
    let link = base.join("override-symlink");
    std::os::unix::fs::symlink(&target, &link).map_err(|e| e.to_string())?;
    expect_code(
        locate_with(&override_only(link.to_str().unwrap_or_default()), probe),
        "ledger-unusable",
    )?;
    if target.join(FENCE).exists() {
        return Err("the ledger followed the symlink".to_string());
    }
    Ok(())
}

fn override_no_sticky(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("override-no-sticky");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).map_err(|e| e.to_string())?;
    let why = expect_code(
        locate_with(&override_only(root.to_str().unwrap_or_default()), probe),
        "ledger-unusable",
    )?;
    if !why.contains("sticky") {
        return Err(format!("the refusal does not name the sticky bit: {why}"));
    }
    Ok(())
}

fn override_shared_flat(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("override-shared");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).map_err(|e| e.to_string())?;
    let ledger = locate_with(&override_only(root.to_str().unwrap_or_default()), probe)
        .map_err(|e| e.to_string())?;
    if ledger.layout() != Layout::Flat {
        return Err("a shared override must be laid out flat".to_string());
    }
    layout_files(&root, Layout::Flat)?;
    let lock = ledger
        .lock_path(webprobe_lease::RecordKind::Grant, "g1")
        .map_err(|e| e.to_string())?;
    let name = lock
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name != format!("grant-{}-g1.lock", euid()) {
        return Err(format!("a flat lock must carry the uid: {name}"));
    }
    Ok(())
}

fn flat_with_subdirs(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("flat-subdirs");
    fs::create_dir_all(root.join("grants")).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).map_err(|e| e.to_string())?;
    expect_code(locate_with(&chain(None, root), probe), "ledger-unusable").map(drop)
}

fn chain_run_created(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let dir = base.join("chain-created");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let run = dir.join("run-webprobe");
    let tmp = dir.join("tmp-webprobe");
    let ledger =
        locate_with(&chain(Some(run.clone()), tmp.clone()), probe).map_err(|e| e.to_string())?;
    if ledger.root() != run || ledger.layout() != Layout::Nested {
        return Err(format!(
            "chose {} {:?}",
            ledger.root().display(),
            ledger.layout()
        ));
    }
    let mode = fs::metadata(&run).map_err(|e| e.to_string())?.mode() & 0o7777;
    if mode != 0o1777 {
        return Err(format!("the run root must be 1777, got {mode:o}"));
    }
    if tmp.exists() {
        return Err("the tmp root was touched".to_string());
    }
    layout_files(&run, Layout::Nested)
}

fn chain_run_cannot_exist(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let dir = base.join("chain-fallthrough");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let run = dir.join("missing-parent").join("webprobe");
    let tmp = dir.join("tmp-webprobe");
    let ledger =
        locate_with(&chain(Some(run.clone()), tmp.clone()), probe).map_err(|e| e.to_string())?;
    if ledger.root() != tmp || ledger.layout() != Layout::Flat {
        return Err(format!(
            "chose {} {:?}",
            ledger.root().display(),
            ledger.layout()
        ));
    }
    let mode = fs::metadata(&tmp).map_err(|e| e.to_string())?.mode() & 0o7777;
    if mode != 0o1777 {
        return Err(format!("the tmp root must be 1777 sticky, got {mode:o}"));
    }
    if run.parent().is_some_and(Path::exists) {
        return Err("a missing parent was invented".to_string());
    }
    layout_files(&tmp, Layout::Flat)
}

fn chain_run_network(base: &Path) -> Result<(), String> {
    let dir = base.join("chain-network");
    let run = dir.join("run-webprobe");
    fs::create_dir_all(&run).map_err(|e| e.to_string())?;
    let tmp = dir.join("tmp-webprobe");
    let probe = SeamProbe::new(FsKind::Local).map(&run, FsKind::Network);
    expect_code(
        locate_with(&chain(Some(run), tmp.clone()), &probe),
        "ledger-unusable",
    )?;
    if tmp.exists() {
        return Err("fell through to the tmp root after a wrong run root".to_string());
    }
    Ok(())
}

fn chain_run_not_dir(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let dir = base.join("chain-notdir");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let run = dir.join("run-webprobe");
    fs::write(&run, b"").map_err(|e| e.to_string())?;
    let tmp = dir.join("tmp-webprobe");
    expect_code(
        locate_with(&chain(Some(run), tmp.clone()), probe),
        "ledger-unusable",
    )?;
    if tmp.exists() {
        return Err("fell through to the tmp root after a wrong run root".to_string());
    }
    Ok(())
}

fn chain_tmp_network(base: &Path) -> Result<(), String> {
    let dir = base.join("chain-tmp-network");
    let tmp = dir.join("tmp-webprobe");
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let probe = SeamProbe::new(FsKind::Network);
    expect_code(locate_with(&chain(None, tmp), &probe), "ledger-unusable").map(drop)
}

/// Both default-root stand-ins are regular files, never a permission
/// that uid 0 bypasses: the run root refuses where it stands, and with
/// the run root absent the tmp root refuses. Neither file changes.
fn chain_both_unusable(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let dir = base.join("chain-both-unusable");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let run = dir.join("run-webprobe");
    let tmp = dir.join("tmp-webprobe");
    for path in [&run, &tmp] {
        fs::write(path, b"not a directory\n").map_err(|e| e.to_string())?;
    }
    let why = expect_code(
        locate_with(&chain(Some(run.clone()), tmp.clone()), probe),
        "ledger-unusable",
    )?;
    if !why.contains(&*run.to_string_lossy()) {
        return Err(format!("the refusal does not name the run root: {why}"));
    }
    let why = expect_code(
        locate_with(
            &chain(Some(dir.join("absent").join("webprobe")), tmp.clone()),
            probe,
        ),
        "ledger-unusable",
    )?;
    if !why.contains(&*tmp.to_string_lossy()) {
        return Err(format!("the refusal does not name the tmp root: {why}"));
    }
    for path in [&run, &tmp] {
        if fs::read(path).map_err(|e| e.to_string())? != b"not a directory\n" {
            return Err(format!("{} was changed", path.display()));
        }
    }
    Ok(())
}

/// The default chain's shape, read without touching either root.
fn chain_defaults() -> Result<(), String> {
    let c = Candidates::from_env();
    if c.tmp_root != Path::new("/tmp/webprobe") {
        return Err(format!("tmp root {}", c.tmp_root.display()));
    }
    let expected_run = if cfg!(target_os = "macos") {
        None
    } else {
        Some(PathBuf::from("/run/webprobe"))
    };
    if c.run_root != expected_run {
        return Err(format!("run root {:?}", c.run_root));
    }
    Ok(())
}

/// The real statfs probe on the host: the scratch directory is local
/// and `/dev/shm` is tmpfs. Read-only; nothing is created there.
fn statfs_pair(base: &Path) -> Result<(), String> {
    let local = StatfsProbe.kind(base).map_err(|e| e.to_string())?;
    let shm = StatfsProbe
        .kind(Path::new("/dev/shm"))
        .map_err(|e| e.to_string())?;
    println!(
        "  statfs {} = {local:?}, /dev/shm = {shm:?}",
        base.display()
    );
    match (local, shm) {
        (FsKind::Local | FsKind::Tmpfs, FsKind::Tmpfs) if local != FsKind::Network => Ok(()),
        other => Err(format!("unexpected kinds {other:?}")),
    }
}

/// The ledger root never comes from the CWD: a child started inside an
/// unrelated directory creates nothing there.
fn cwd_independent(base: &Path) -> Result<(), String> {
    let cwd = base.join("cwd");
    fs::create_dir_all(&cwd).map_err(|e| e.to_string())?;
    let root = base.join("cwd-ledger");
    let out = child(
        &["__locate"],
        &[("WEBPROBE_LEDGER", root.to_str().unwrap_or_default())],
        Some(&cwd),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    if stdout.trim() != format!("ok {} nested", root.display()) {
        return Err(format!("child said {stdout:?}"));
    }
    let left: Vec<_> = fs::read_dir(&cwd)
        .map_err(|e| e.to_string())?
        .flatten()
        .collect();
    if !left.is_empty() {
        return Err(format!("{} entries appeared in the CWD", left.len()));
    }
    Ok(())
}

fn invalid_id(base: &Path, probe: &dyn FsProbe) -> Result<(), String> {
    let root = base.join("invalid-id");
    let ledger = locate_with(&override_only(root.to_str().unwrap_or_default()), probe)
        .map_err(|e| e.to_string())?;
    for id in ["", "../fence", "a/b", "x.lock", "g 1"] {
        expect_code(
            ledger.record_path(webprobe_lease::RecordKind::Grant, id),
            "ledger-invalid-id",
        )
        .map_err(|e| format!("{id:?}: {e}"))?;
    }
    Ok(())
}

/// A copy of this binary an unprivileged user can execute.
fn nobody_binary(base: &Path) -> PathBuf {
    let dir = base.join("nobody-bin");
    fs::create_dir_all(&dir).expect("the nobody bin directory");
    fs::set_permissions(base, fs::Permissions::from_mode(0o755)).expect("a traversable base");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("a traversable bin");
    let bin = dir.join("webprobe-lease-fixtures");
    fs::copy(std::env::current_exe().expect("the current binary"), &bin).expect("a binary copy");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("an executable copy");
    bin
}

fn as_nobody(bin: &Path, args: &[&str], env: &[(&str, &str)]) -> Result<String, String> {
    use std::os::unix::process::CommandExt;
    let mut command = std::process::Command::new(bin);
    command
        .args(args)
        .env_clear()
        .current_dir("/")
        .uid(NOBODY)
        .gid(NOBODY)
        .stdin(std::process::Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    let out = command.output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// An existing root the process cannot write is refused by a real
/// unprivileged user — no permission bypass answers for it.
fn unwritable_root(base: &Path, bin: &Path) -> Result<(), String> {
    let root = base.join("unwritable");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let stdout = as_nobody(
        bin,
        &["__locate"],
        &[("WEBPROBE_LEDGER", root.to_str().unwrap_or_default())],
    )?;
    if !stdout.starts_with("err ledger-unusable") {
        return Err(format!("nobody said {stdout:?}"));
    }
    Ok(())
}

/// For an unprivileged user a run root that cannot be created moves the
/// chain on to the shared, sticky, flat tmp root — whose fence a root
/// process created and the user can still lock — and the user's lock
/// carries the user's uid.
fn nonroot_fallthrough(base: &Path, bin: &Path) -> Result<(), String> {
    let dir = base.join("nonroot");
    let rootonly = dir.join("rootonly");
    fs::create_dir_all(&rootonly).map_err(|e| e.to_string())?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    fs::set_permissions(&rootonly, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let run = rootonly.join("webprobe");
    let tmp = dir.join("tmp-webprobe");
    // The root process lays out the shared root first.
    locate_with(&chain(None, tmp.clone()), &StatfsProbe).map_err(|e| e.to_string())?;
    let stdout = as_nobody(
        bin,
        &[
            "__chain-hold",
            run.to_str().unwrap_or_default(),
            tmp.to_str().unwrap_or_default(),
            "g1",
        ],
        &[],
    )?;
    let expected = format!("ok {} flat held", tmp.display());
    if stdout.trim() != expected {
        return Err(format!("nobody said {stdout:?}, expected {expected:?}"));
    }
    if run.exists() {
        return Err("the run root was created by an unprivileged user".to_string());
    }
    let lock = tmp.join(format!("grant-{NOBODY}-g1.lock"));
    let md = fs::metadata(&lock).map_err(|e| format!("{}: {e}", lock.display()))?;
    if md.uid() != NOBODY {
        return Err(format!("the lock is owned by uid {}", md.uid()));
    }
    Ok(())
}
