//! The leased launch and the execution it opens: the binary starts
//! once under the run's grant, joins its scope, is proven over CDP,
//! executes the document's program over the driver, then is torn down
//! whole.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use webprobe_driver::{
    BrowserDriver as _, CdpPage, EnginePage, Error as DriverError, Identity, LaunchConfig,
};
use webprobe_lease::Class;
use webprobe_report::{Code, Limitation};

use crate::browsers::realize::Realized;
use crate::browsers::resolve::Resolved;
use crate::exec;
use crate::interrupt::{self, Shared};
use crate::lease::{self, Sampler, Slot};
use crate::{Accepted, Failure, Terminal, Vetted};

/// Launch `resolved` under the run's held grant, prove it over CDP,
/// execute the accepted program, tear the browser down, and return the
/// run's verdict. The launch record is written once the proof holds,
/// before any step runs; the teardown happens while the grant is still
/// in the slot, so its release ends an empty scope. A realized policy
/// carries its bind mounts into the launch's private namespace; the
/// caller keeps the realization alive until this returns.
pub(crate) fn drive(
    resolved: &Resolved,
    accepted: &Accepted,
    policy: &crate::run::RunPolicy,
    shared: &Shared,
    emitter: &mut Terminal,
    realized: Option<&Realized>,
) -> Result<Vetted, Failure> {
    let process = &accepted.program.process;
    // The run's one browser home: per-run, private, removed on every
    // way out. Its profile directory is fresh beside it unless the
    // document named a reused path, which stays the caller's.
    let root = profile_root(accepted.tree.id(), shared)?;
    let home = root.join("home");
    let user_data_dir = match &process.persistent_profile {
        Some(spelled) => {
            let profile = accepted.root.join(spelled);
            clear_singletons(&profile)?;
            profile
        }
        None => root.join("profile"),
    };
    let extension = match &process.extension {
        Some(webprobe_plan::ExtensionMode::Unpacked(spelled)) => Some(accepted.root.join(spelled)),
        // A forced extension arrives through the browser's policy, not
        // a load switch; realize wrote it before the queue. The enum is
        // non-exhaustive across the crate boundary, so a future mode
        // lands here as no load switch either.
        _ => None,
    };
    let mounts = realized.map(|run| run.binds.clone()).unwrap_or_default();
    // The browser's own output lands in a private staging file beside
    // its home, written by the child directly.
    let output = crate::browser_log::Staged::open(&root)?;
    // The run's TLS front, when the run names TLS hostnames: minted and
    // listening before the browser starts, stopped after it is gone.
    let front = start_front(accepted, policy, shared)?;
    let cfg =
        LaunchConfig {
            binary: &resolved.path,
            class: resolved.class,
            home: &home,
            user_data_dir: &user_data_dir,
            extension: extension.as_deref(),
            version: resolved.version(),
            mounts: &mounts,
            host_map: &policy.host_map,
            tls: front.as_ref(),
            proxy: accepted.program.process.proxy.as_ref().map(|proxy| {
                webprobe_driver::ProxyLaunch {
                    url: &proxy.url,
                    bypass: proxy.bypass.as_deref(),
                }
            }),
            output: Some(output.file()),
            automation_reported: webprobe_solver::automation_reported(policy.solver.as_ref()),
        };
    let driven = drive_within(resolved, accepted, policy, shared, emitter, &cfg);
    // What the front saw, once the browser that used it is gone; the
    // listeners stop with it.
    let traffic = front.as_ref().map(webprobe_driver::TlsFront::traffic);
    drop(front);
    if let Some(traffic) = traffic {
        let recorded = crate::run::record(shared, |provenance| provenance.set_tls_traffic(traffic));
        if driven.is_ok() {
            recorded?;
        }
    }
    // The browser is gone: its output's tail lands, redacted, before
    // the staging file goes with the tree. The run's own failure keeps
    // its verdict (a crash quoting the browser's last lines); a log
    // that cannot land fails a run that would otherwise stand.
    let landed = output.land(&accepted.tree, shared);
    // The staged tree goes on every way out, whatever the profile it
    // holds: a reused profile is outside it and survives.
    let removed = remove_tree(&root);
    interrupt::lock(shared).staged.retain(|dir| *dir != root);
    flush(shared, emitter);
    let outcome = match (driven, landed) {
        (Ok(outcome), Ok(_)) => outcome,
        (Ok(_), Err(failure)) => return Err(failure),
        // The log of an attached browser is its own, not this run's.
        (Err(failure), Ok(_)) if policy.attach.is_some() => return Err(gone(failure)),
        (Err(failure), Ok(landed)) => return Err(landed.explain(failure)),
        (Err(failure), Err(_)) => return Err(failure),
    };
    removed.map_err(|error| Failure::infra(format!("launch: {}: {error}", root.display())))?;
    Ok(outcome)
}

/// A lost connection to an attached browser, said as what it is most
/// often: the person closed it.
fn gone(failure: Failure) -> Failure {
    // A tab's own process may end while the browser goes on.
    let whole = failure.code == Some(webprobe_report::Code::BackendCrashed)
        && !failure.message.contains("the page's own process ended");
    if !whole {
        return failure;
    }
    Failure {
        message: format!(
            "{} (the attached browser was closed or ended by itself; webprobe did not end it)",
            failure.message
        ),
        ..failure
    }
}

/// Mint and start the run's TLS front for its `--tls-host` names, and
/// record it: `run.json` gains `tls` (the hosts, the pinned SPKI hash,
/// the certificates' digests and validity, each listener and its
/// upstream), and the run tree keeps the public certificates under
/// `tls/certificates.pem`. No private key is written anywhere.
fn start_front(
    accepted: &Accepted,
    policy: &crate::run::RunPolicy,
    shared: &Shared,
) -> Result<Option<webprobe_driver::TlsFront>, Failure> {
    if policy.tls_hosts.is_empty() {
        return Ok(None);
    }
    let front = webprobe_driver::TlsFront::start(&policy.host_map, &policy.tls_hosts)
        .map_err(|why| Failure::infra(format!("launch: {why}")))?;
    let dir = accepted.tree.path().join("tls");
    fs::create_dir_all(&dir)
        .map_err(|error| Failure::infra(format!("launch: {}: {error}", dir.display())))?;
    let file = dir.join("certificates.pem");
    fs::write(&file, front.certificates_pem())
        .map_err(|error| Failure::infra(format!("launch: {}: {error}", file.display())))?;
    let mut record = front.record();
    record["certificates"] = json!("tls/certificates.pem");
    crate::run::record(shared, |provenance| provenance.set_tls(record))?;
    Ok(Some(front))
}

/// The per-run browser tree under the state home:
/// `$state/webprobe/profiles/<runid>/`, private, holding the browser's
/// isolated `home` and its fresh `profile` directory when the run
/// reused none. Both go on every way out.
pub(crate) fn profile_root(runid: &str, shared: &Shared) -> Result<PathBuf, Failure> {
    let root = crate::input::state_home()?
        .join("webprobe")
        .join("profiles")
        .join(runid);
    if let Some(all) = root.parent() {
        sweep(all);
    }
    interrupt::lock(shared).staged.push(root.clone());
    make_private(&root)?;
    let held = hold(&root).map_err(|error| {
        Failure::infra(format!("launch: {}: {error}", root.join(HELD).display()))
    })?;
    interrupt::lock(shared).profile_lock = Some(held);
    make_private(&root.join("home"))?;
    Ok(root)
}

/// The lock a run holds on its browser tree while it lives.
const HELD: &str = "run.lock";

/// Lock the tree. The lock takes its name once it is held, so a sweep
/// never finds it free while its run is starting.
fn hold(root: &std::path::Path) -> std::io::Result<fs::File> {
    let staged = root.join(".run.lock");
    let file = fs::File::create(&staged)?;
    if !take(&file) {
        return Err(std::io::Error::last_os_error());
    }
    fs::rename(&staged, root.join(HELD))?;
    Ok(file)
}

/// Take the file's lock if it is free.
fn take(file: &fs::File) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open for the duration of the call.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Remove the browser trees of runs that were killed: those whose lock
/// is there and free. One without a lock is left alone, and a failure
/// is left for the next run.
fn sweep(all: &std::path::Path) {
    for entry in fs::read_dir(all).into_iter().flatten().flatten() {
        let tree = entry.path();
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let Ok(lock) = fs::File::open(tree.join(HELD)) else {
            continue;
        };
        if !take(&lock) {
            continue;
        }
        // The lock goes last: without it the next sweep would pass by what
        // this one could not remove.
        let rest = fs::read_dir(&tree).into_iter().flatten().flatten();
        let all_gone =
            rest.filter(|entry| entry.file_name() != HELD)
                .all(|entry| match entry.file_type() {
                    Ok(kind) if kind.is_dir() => fs::remove_dir_all(entry.path()).is_ok(),
                    _ => fs::remove_file(entry.path()).is_ok(),
                });
        if all_gone {
            let _ = fs::remove_dir_all(&tree);
        }
    }
}

/// The run's own home/profile tree, retried while a straggler helper
/// keeps a file open inside it.
pub(crate) fn remove_tree(dir: &std::path::Path) -> Result<(), std::io::Error> {
    let mut last = fs::remove_dir_all(dir);
    for _ in 0..10 {
        if last.is_ok() || !dir.exists() {
            return last;
        }
        std::thread::sleep(Duration::from_millis(200));
        last = fs::remove_dir_all(dir);
    }
    last
}

/// The singleton artifacts a closed chromium leaves in its profile:
/// on reuse they hand the next start to a dead instance, which exits
/// before it ever binds a port. None runs when a launch is prepared.
fn clear_singletons(profile: &std::path::Path) -> Result<(), Failure> {
    for name in [
        "SingletonLock",
        "SingletonSocket",
        "SingletonCookie",
        "DevToolsActivePort",
    ] {
        let path = profile.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => fs::remove_file(&path)
                .map_err(|error| Failure::infra(format!("launch: {}: {error}", path.display())))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Failure::infra(format!(
                    "launch: {}: {error}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// The serves, the launch, the execution and the teardown, in order:
/// serves start before any browser and stop after it, on every way
/// out, so no serve outlives the grant.
fn drive_within(
    resolved: &Resolved,
    accepted: &Accepted,
    policy: &crate::run::RunPolicy,
    shared: &Shared,
    emitter: &mut Terminal,
    cfg: &LaunchConfig<'_>,
) -> Result<Vetted, Failure> {
    let _ = emitter;
    let exe = std::env::current_exe()
        .map_err(|error| Failure::infra(format!("launch: the serve binary: {error}")))?;
    let mut serves = Vec::new();
    let outcome = match start_serves(&exe, accepted, shared, &mut serves) {
        Err(failure) => Err(failure),
        Ok(origins) => browser(resolved, accepted, policy, shared, emitter, cfg, origins),
    };
    // The whole serve teardown, before the grant leaves the slot. The
    // run's own failure keeps its verdict; a serve that leaves its port
    // behind when the run passed is the failure that names it.
    let mut outcome = outcome;
    for handle in serves.drain(..) {
        if let Err(error) = handle.stop()
            && outcome.is_ok()
        {
            outcome = Err(serve_failure(error));
        }
    }
    outcome
}

/// Place every `serve` header's root under the grant — the spawn runs
/// under the run lock, like the browser's — and gate each readiness
/// outside it. Returns the origins the header's names bind.
fn start_serves(
    exe: &std::path::Path,
    accepted: &Accepted,
    shared: &Shared,
    serves: &mut Vec<webprobe_ext::serve::Handle>,
) -> Result<Vec<(String, String)>, Failure> {
    if accepted.program.serves.is_empty() {
        return Ok(Vec::new());
    }
    let mut placed = Vec::new();
    for serve in &accepted.program.serves {
        // The plan refuses a `serve` that names neither form; the
        // command form derives its port from the command's own path.
        let derived_from = serve
            .dir
            .clone()
            .or_else(|| serve.command.clone())
            .ok_or_else(|| {
                Failure::infra(format!(
                    "launch: the serve `as={}` names neither dir nor command",
                    serve.name
                ))
            })?;
        let spec = webprobe_ext::serve::Spec {
            dir: derived_from,
            command: serve.command.clone(),
            health: serve.health.clone(),
            name: serve.name.clone(),
            csp: serve.csp.clone(),
        };
        let pending = {
            let run = interrupt::lock(shared);
            let Slot::Granted(holding) = &run.lease else {
                return Err(Failure::coded(
                    Code::LaunchWithoutGrant,
                    "no grant is held for the serves".to_owned(),
                ));
            };
            webprobe_ext::serve::place(&holding.grant, exe, &spec).map_err(serve_failure)?
        };
        match pending.ready(SERVE_READINESS) {
            Ok(handle) => placed.push(handle),
            Err(error) => {
                stop_placed(placed);
                return Err(serve_failure(error));
            }
        }
    }
    // What the serves hold, recorded before the first step runs.
    let records: Vec<Value> = placed
        .iter()
        .map(|handle| {
            let mut record = match &handle.command {
                Some(command) => json!({
                    "command": command.to_string_lossy(),
                    "origin": handle.origin,
                    "port": handle.port,
                    "pid": handle.pid,
                    "cgroup": handle.cgroup,
                }),
                None => json!({
                    "dir": handle.dir.to_string_lossy(),
                    "origin": handle.origin,
                    "port": handle.port,
                    "pid": handle.pid,
                    "cgroup": handle.cgroup,
                }),
            };
            if let Some((path, healthy_ms)) = &handle.health {
                record["health"] = json!(path);
                record["healthy_ms"] = json!(healthy_ms);
            }
            record
        })
        .collect();
    crate::run::record(shared, |provenance| provenance.set_serves(records))?;
    let origins = placed
        .iter()
        .map(|handle| (handle.name.clone(), handle.origin.clone()))
        .collect();
    serves.extend(placed);
    Ok(origins)
}

/// Stop serves placed so far, in reverse; the first failure is
/// reported, the rest still stop.
pub(crate) fn stop_placed(placed: Vec<webprobe_ext::serve::Handle>) -> Option<Failure> {
    let mut failure = None;
    for handle in placed.into_iter().rev() {
        if let Err(error) = handle.stop() {
            failure = failure.or_else(|| Some(serve_failure(error)));
        }
    }
    failure
}

/// How long a serve may take to accept its first connection.
pub(crate) const SERVE_READINESS: Duration = Duration::from_secs(5);

/// Attach to the browser at `endpoint`. The grant is held already, so
/// the run counts against the queue like any other, but the browser
/// runs outside it: nothing measures, bounds or ends it.
pub(crate) fn attached(
    endpoint: webprobe_driver::attach::Endpoint,
    shared: &Shared,
) -> Result<(webprobe_driver::Driver, Result<Sampler, Failure>), Failure> {
    let sampler = Sampler::start(shared);
    match webprobe_driver::attach::attach(endpoint) {
        Ok(driver) => {
            interrupt::lock(shared).attached = driver.owned();
            Ok((driver, sampler))
        }
        Err(error) => {
            stop_sampler(sampler, shared)?;
            Err(driver_failure(error))
        }
    }
}

/// Start the class's browser under the grant and prove it. The spawns
/// run under the run lock, so a signal finds them inside it; nothing
/// slow holds it: the readiness wait and the connect run outside.
pub(crate) fn started(
    resolved: &Resolved,
    shared: &Shared,
    cfg: &LaunchConfig<'_>,
) -> Result<(webprobe_driver::Driver, Result<Sampler, Failure>), Failure> {
    let (spawned, probe) = {
        let run = interrupt::lock(shared);
        let Slot::Granted(holding) = &run.lease else {
            return Err(without_grant());
        };
        let spawned =
            webprobe_driver::launch::start(&holding.grant, cfg).map_err(driver_failure)?;
        let probe = match resolved.version() {
            Some(_) => None,
            None => Some(
                webprobe_driver::launch::version_probe(&holding.grant, cfg)
                    .map_err(driver_failure)?,
            ),
        };
        (spawned, probe)
    };
    let identity = match (cfg.named_identity(), probe) {
        (Some(identity), _) => identity,
        (None, Some(probe)) => {
            let line = probe.line().map_err(driver_failure)?;
            Identity::from_line(resolved.class, &line)
        }
        (None, None) => {
            return Err(Failure::infra(
                "launch: an override's identity was never probed".to_owned(),
            ));
        }
    };
    let sampler = Sampler::start(shared);
    match spawned.connect(identity) {
        Ok(driver) => Ok((driver, sampler)),
        Err(error) => {
            stop_sampler(sampler, shared)?;
            Err(driver_failure(error))
        }
    }
}

/// The browser's launch, proof, the executed program and its teardown.
fn browser(
    resolved: &Resolved,
    accepted: &Accepted,
    policy: &crate::run::RunPolicy,
    shared: &Shared,
    emitter: &mut Terminal,
    cfg: &LaunchConfig<'_>,
    origins: Vec<(String, String)>,
) -> Result<Vetted, Failure> {
    let _ = emitter;
    if let Some(engine) = resolved.engine() {
        let engine = match engine {
            crate::browsers::Engine::Firefox => webprobe_driver::Engine::Firefox,
            crate::browsers::Engine::Webkit => webprobe_driver::Engine::Webkit,
            crate::browsers::Engine::Chromium => {
                return Err(Failure::infra(
                    "launch: the chromium engine is a class backend, never an engine launch"
                        .to_owned(),
                ));
            }
        };
        return engine_browser(resolved, accepted, policy, shared, cfg, origins, engine);
    }
    let (driver, sampler) = match policy.attach {
        Some(endpoint) => attached(endpoint, shared)?,
        None => started(resolved, shared, cfg)?,
    };
    // What the proof observed, recorded before the first step runs.
    let observed = launch_observed(&driver, resolved.class);
    let limits = declare_limits(shared, &driver);
    crate::run::record_launch(shared, observed)?;
    let queued_ms = interrupt::lock(shared).queued_ms;
    let secrets = interrupt::lock(shared).secrets.clone();
    // The manifest-served provider host, when the run accepted a
    // manifest: one process per provider, lazily started under the
    // grant, stopped and its logs scrubbed before the teardown.
    let mut providers = accepted.manifest.as_ref().map(|manifest| {
        let vault = secrets.clone();
        webprobe_provider::subprocess::Subprocess::new(
            manifest.clone(),
            Box::new(GrantLauncher { shared }),
            accepted.tree.path().join("logs"),
            Box::new(move |text: &mut String| {
                let _ = vault.redact(text);
            }),
        )
    });
    let hosted: Option<&mut dyn webprobe_provider::Host> = match providers.as_mut() {
        Some(host) => Some(host),
        None => None,
    };
    let external = GrantLauncher { shared };
    // The `http` step resolves as the browser does: a front's hostnames
    // onto its listeners.
    let rules = match cfg.tls {
        Some(front) => front.browser_rules(cfg.host_map),
        None => cfg.host_map.to_vec(),
    };
    let mut execution = exec::Execution {
        program: &accepted.program,
        shared,
        runid: accepted.tree.id(),
        class: resolved.class.spelling(),
        class_source: accepted.class_source.unwrap_or("default"),
        purpose: accepted.purpose,
        queued_ms,
        limits,
        origins,
        sets: &policy.sets,
        bail: policy.bail,
        root: accepted.root.clone(),
        hosts: &accepted.hosts,
        downloads: accepted.tree.path().join("downloads"),
        shots: accepted.tree.path().join("shots"),
        audits: accepted.tree.path().join("audits"),
        har: accepted.program.har,
        net: accepted.tree.path().join("net"),
        secrets,
        providers: hosted,
        sources: accepted.manifest.as_ref(),
        external: Some(&external),
        browser: Some(resolved.path.clone()),
        host_map: &rules,
        front: cfg.tls,
        capture_storage: accepted.program.capture_storage,
        solver: policy.solver.as_ref(),
    };
    let mut page = CdpPage::new(driver);
    if policy.attach.is_some() {
        page.enable_shared_profile();
    }
    let executed = exec::execute(&mut execution, &mut page);
    if let Some(host) = providers.as_mut() {
        host.finish();
    }
    // The whole teardown — targets closed, websocket closed gracefully,
    // reader joined, child stopped — before the grant can leave the
    // slot and end the scope. It runs on the failure paths too.
    interrupt::lock(shared).meters.net_final = page.net_counts();
    let teardown = page.into_driver().close();
    let _ = teardown;
    // The reused profile's version marker is written only once the
    // browser that ran on it is gone, so it never races the profile's
    // own writes.
    if let Some(version) = resolved.version()
        && let Some(spelled) = &accepted.program.process.persistent_profile
    {
        mark_profile(&accepted.root.join(spelled), version)?;
    }
    // A browser killed for its memory shows first as a lost connection:
    // the last round names what ended it.
    if executed
        .as_ref()
        .is_err_and(|failure| failure.code == Some(Code::BackendCrashed))
    {
        lease::sample(&mut interrupt::lock(shared));
    }
    stop_sampler(sampler, shared)?;
    executed
}

/// The engine launch record: what the proved engine driver observed
/// about itself — the same shape the class driver's record prints, with
/// no sandbox posture (neither engine carries one) and the engine's own
/// proof answer as the product line.
pub(crate) fn engine_launch_observed(
    driver: &webprobe_driver::EngineDriver,
    engine: webprobe_driver::Engine,
) -> Value {
    let identity = driver.identity();
    let product = match engine {
        webprobe_driver::Engine::Firefox => driver
            .proof
            .get("capabilities")
            .and_then(|caps| caps.get("browserName"))
            .cloned()
            .unwrap_or(Value::Null),
        webprobe_driver::Engine::Webkit => Value::String("WPE WebKit".to_owned()),
    };
    json!({
        "argv": driver.argv,
        "pid": driver.pid,
        "cgroup": driver.cgroup,
        "witnessed": true,
        "endpoint": driver.url,
        "sandbox": null,
        "identity": {
            "version": identity.version,
            "verified": identity.verified,
            "declaration": identity.declaration_name(Class::Full),
        },
        "product": product,
    })
}

/// Declare what the launch proof found the run cannot vouch for, on the
/// process's record, and answer the same list for the report.
pub(crate) fn declare_limits(shared: &Shared, driver: &webprobe_driver::Driver) -> Vec<Limitation> {
    launch_limits(
        shared,
        driver.sandbox,
        driver.identity().verified,
        driver.is_attached(),
    )
}

fn launch_limits(
    shared: &Shared,
    sandbox: Option<&str>,
    verified: bool,
    attached: bool,
) -> Vec<Limitation> {
    let limits: Vec<Limitation> = [
        (
            sandbox == Some("no-sandbox-euid0"),
            Limitation::SandboxDisabledAtRoot,
        ),
        (!verified, Limitation::UnverifiedBrowserIdentity),
        (attached, Limitation::AttachedBrowser),
        (legacy_cgroups(), Limitation::CgroupV1Enforcement),
    ]
    .into_iter()
    .filter_map(|(holds, limit)| holds.then_some(limit))
    .collect();
    interrupt::lock(shared).limits.extend(limits.clone());
    limits
}

/// The engine run's browser: the same grant, scope and cgroup witness,
/// the engine's own protocol proof, and the engine page over the one
/// program. An engine resolves only the managed install, so no version
/// probe runs; and every policy option (client certificates, forced
/// extensions) needs a capability the engines declare `No`, so no
/// realization stands either — the vet pass refused the document first.
fn engine_browser(
    resolved: &Resolved,
    accepted: &Accepted,
    policy: &crate::run::RunPolicy,
    shared: &Shared,
    cfg: &LaunchConfig<'_>,
    origins: Vec<(String, String)>,
    engine: webprobe_driver::Engine,
) -> Result<Vetted, Failure> {
    let spawned = {
        let run = interrupt::lock(shared);
        let Slot::Granted(holding) = &run.lease else {
            return Err(without_grant());
        };
        webprobe_driver::engine::start(&holding.grant, cfg, engine).map_err(driver_failure)?
    };
    let sampler = Sampler::start(shared);
    let observed = engine_launch_observed(&spawned, engine);
    let limits = launch_limits(shared, None, spawned.identity().verified, false);
    crate::run::record_launch(shared, observed)?;
    let queued_ms = interrupt::lock(shared).queued_ms;
    let secrets = interrupt::lock(shared).secrets.clone();
    let mut providers = accepted.manifest.as_ref().map(|manifest| {
        let vault = secrets.clone();
        webprobe_provider::subprocess::Subprocess::new(
            manifest.clone(),
            Box::new(GrantLauncher { shared }),
            accepted.tree.path().join("logs"),
            Box::new(move |text: &mut String| {
                let _ = vault.redact(text);
            }),
        )
    });
    let hosted: Option<&mut dyn webprobe_provider::Host> = match providers.as_mut() {
        Some(host) => Some(host),
        None => None,
    };
    let external = GrantLauncher { shared };
    let mut execution = exec::Execution {
        program: &accepted.program,
        shared,
        runid: accepted.tree.id(),
        class: resolved.class.spelling(),
        class_source: accepted.class_source.unwrap_or("default"),
        purpose: accepted.purpose,
        queued_ms,
        limits,
        origins,
        sets: &policy.sets,
        bail: policy.bail,
        root: accepted.root.clone(),
        hosts: &accepted.hosts,
        downloads: accepted.tree.path().join("downloads"),
        shots: accepted.tree.path().join("shots"),
        audits: accepted.tree.path().join("audits"),
        har: accepted.program.har,
        net: accepted.tree.path().join("net"),
        secrets,
        providers: hosted,
        sources: accepted.manifest.as_ref(),
        external: Some(&external),
        browser: Some(resolved.path.clone()),
        host_map: &policy.host_map,
        front: None,
        capture_storage: accepted.program.capture_storage,
        // The engines declare no challenge handling: their pages are
        // left as they are.
        solver: None,
    };
    let mut page = EnginePage::new(spawned);
    let executed = exec::execute(&mut execution, &mut page);
    if let Some(host) = providers.as_mut() {
        host.finish();
    }
    // The engine teardown: the connection closed, the child stopped,
    // before the grant leaves the slot and ends the scope.
    let teardown = page.close();
    let _ = teardown;
    stop_sampler(sampler, shared)?;
    executed
}

/// The launch record: what the connected browser proved about itself.
/// Whether the grant is enforced through cgroup v1, which every run on
/// such a host declares.
fn legacy_cgroups() -> bool {
    webprobe_lease::ProcRoots::host().hierarchy() == webprobe_lease::Hierarchy::Legacy
}

pub(crate) fn launch_observed(driver: &webprobe_driver::Driver, class: Class) -> Value {
    let identity = driver.identity();
    // An attached browser's argv, process and placement are not ours to
    // state.
    let ours = !driver.is_attached();
    json!({
        "argv": ours.then_some(&driver.argv),
        "pid": ours.then_some(driver.pid),
        "cgroup": ours.then_some(&driver.cgroup),
        "witnessed": ours,
        "endpoint": driver.url,
        "sandbox": driver.sandbox,
        "identity": {
            "version": identity.version,
            "verified": identity.verified,
            "declaration": identity.declaration_name(class),
        },
        "product": driver.proof.get("product").cloned().unwrap_or(Value::Null),
    })
}

/// One directory, created private whatever the umask.
fn make_private(dir: &std::path::Path) -> Result<(), Failure> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .and_then(|()| fs::set_permissions(dir, fs::Permissions::from_mode(0o700)))
        .map_err(|error| Failure::infra(format!("launch: {}: {error}", dir.display())))
}

/// Record in a reused profile's `Local State` which browser wrote it,
/// after that browser has been torn down, so a later run with an older
/// binary refuses the profile instead of corrupting it.
pub(crate) fn mark_profile(profile: &std::path::Path, version: &str) -> Result<(), Failure> {
    let path = profile.join("Local State");
    let mut value = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|error| Failure::infra(format!("launch: {}: {error}", path.display())))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(error) => {
            return Err(Failure::infra(format!(
                "launch: {}: {error}",
                path.display()
            )));
        }
    };
    let marked = value
        .as_object_mut()
        .ok_or_else(|| Failure::infra(format!("launch: {} is no object", path.display())))?;
    marked.insert(
        "webprobe".to_owned(),
        serde_json::json!({ "chromium": version }),
    );
    let bytes =
        serde_json::to_vec(&value).map_err(|error| Failure::infra(format!("launch: {error}")))?;
    fs::write(&path, bytes)
        .map_err(|error| Failure::infra(format!("launch: {}: {error}", path.display())))
}

fn stop_sampler(sampler: Result<Sampler, Failure>, shared: &Shared) -> Result<(), Failure> {
    let stopped = sampler.and_then(Sampler::stop);
    let fault = interrupt::lock(shared).fault.take();
    stopped?;
    fault.map_or(Ok(()), Err)
}

/// Write the lease events recorded so far, outside the run lock.
fn flush(shared: &Shared, emitter: &mut Terminal) {
    let pending = std::mem::take(&mut interrupt::lock(shared).pending);
    let mut delivered = true;
    for event in pending {
        delivered &= emitter.emit(event).is_ok();
    }
    if !delivered {
        lease::fault(
            &mut interrupt::lock(shared),
            Failure::infra("output: an event never reached the terminal".to_owned()),
        );
    }
}

/// A serve's failures onto the exit table: every named variant is an
/// infrastructure code by design; nothing about a serve degrades.
pub(crate) fn serve_failure(error: webprobe_ext::serve::Error) -> Failure {
    let code = match &error {
        webprobe_ext::serve::Error::PortOccupied { .. } => Code::ServePortOccupied,
        webprobe_ext::serve::Error::ReadinessExpired { .. } => Code::ServeReadinessExpired,
        webprobe_ext::serve::Error::Exited { .. } => Code::ServeExited,
        webprobe_ext::serve::Error::Crashed { .. } => Code::ServeCrashed,
        webprobe_ext::serve::Error::Unhealthy { .. } => Code::ServeUnhealthy,
        webprobe_ext::serve::Error::PortLingering { .. } => Code::ServePortLingering,
        _ => return Failure::infra(format!("serve: {error}")),
    };
    Failure::coded(code, error.to_string())
}

/// The launch-without-grant failure: the one place the binary maps
/// the code, beside the driver that raises it.
pub(crate) fn without_grant() -> Failure {
    Failure::coded(
        Code::LaunchWithoutGrant,
        "no grant is held for the launch".to_owned(),
    )
}

/// How a subprocess starts under the run's held grant, like the
/// browser, inside its scope — the one spawn the lease owns. The
/// provider transport and the external audit tools share it, so a
/// Lighthouse run's own browser stays inside the budget too.
pub(crate) struct GrantLauncher<'a> {
    pub(crate) shared: &'a Shared,
}

impl webprobe_provider::subprocess::Launcher for GrantLauncher<'_> {
    fn launch(&self, program: webprobe_lease::Program) -> Result<std::process::Child, String> {
        let run = interrupt::lock(self.shared);
        let Slot::Granted(holding) = &run.lease else {
            return Err("no grant is held for the provider".to_owned());
        };
        webprobe_lease::launch(&holding.grant, program).map_err(|error| error.to_string())
    }
}

/// The driver's failures onto the exit table: the named backend codes
/// keep their names; everything else is an uncoded infrastructure
/// failure.
pub(crate) fn driver_failure(error: DriverError) -> Failure {
    match error {
        DriverError::LaunchWithoutGrant => Failure::coded(
            Code::LaunchWithoutGrant,
            "no grant is held for the launch".to_owned(),
        ),
        DriverError::BackendLaunchFailed(detail) => {
            Failure::coded(Code::BackendLaunchFailed, detail)
        }
        DriverError::BackendCrashed(detail) => Failure::coded(Code::BackendCrashed, detail),
        other => Failure::infra(format!("driver: {other}")),
    }
}
