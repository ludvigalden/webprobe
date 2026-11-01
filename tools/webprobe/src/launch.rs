//! The leased launch proof: the binary starts once under the run's
//! grant, joins its scope, is proven over CDP, then torn down whole.
//! Without a step executor a run still ends here, at the seam.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use serde_json::{Value, json};
use webprobe_driver::{Error as DriverError, Identity, LaunchConfig};
use webprobe_lease::Class;
use webprobe_report::{Code, Limitation};

use crate::browsers::resolve::Resolved;
use crate::interrupt::{self, Shared};
use crate::lease::{self, Sampler, Slot};
use crate::{Failure, Terminal};

/// Launch `resolved` under the run's held grant, prove it over CDP and
/// tear it down. The launch record is written into the run record
/// whether or not the proof held; the teardown happens while the grant
/// is still in the slot, so its release ends an empty scope.
pub(crate) fn prove(
    resolved: &Resolved,
    runid: &str,
    shared: &Shared,
    emitter: &mut Terminal,
) -> Result<Value, Failure> {
    let home = home_dir(runid, shared)?;
    let cfg = LaunchConfig {
        binary: &resolved.path,
        class: resolved.class,
        home: &home,
        version: resolved.version(),
    };
    let proved = prove_within(resolved, shared, &cfg);
    // The staged home goes on every way out.
    let removed = fs::remove_dir_all(&home);
    interrupt::lock(shared).staged.retain(|dir| *dir != home);
    flush(shared, emitter);
    let record = proved?;
    removed.map_err(|error| Failure::infra(format!("launch: {}: {error}", home.display())))?;
    Ok(record)
}

/// The proof's own steps, from the spawns to the teardown.
fn prove_within(
    resolved: &Resolved,
    shared: &Shared,
    cfg: &LaunchConfig<'_>,
) -> Result<Value, Failure> {
    // The spawns run under the run lock, so a signal finds them inside
    // it; nothing slow holds it — the readiness wait, the connect and
    // the teardown all run outside.
    let (spawned, probe) = {
        let run = interrupt::lock(shared);
        let Slot::Granted(holding) = &run.lease else {
            return Err(Failure::coded(
                Code::LaunchWithoutGrant,
                "no grant is held for the launch".to_owned(),
            ));
        };
        let spawned = webprobe_driver::launch::start(&holding.grant, cfg).map_err(failed)?;
        let probe = match resolved.version() {
            Some(_) => None,
            None => {
                Some(webprobe_driver::launch::version_probe(&holding.grant, cfg).map_err(failed)?)
            }
        };
        (spawned, probe)
    };
    let identity = match (cfg.named_identity(), probe) {
        (Some(identity), _) => identity,
        (None, Some(probe)) => {
            let line = probe.line().map_err(failed)?;
            Identity::from_line(resolved.class, &line)
        }
        (None, None) => {
            return Err(Failure::infra(
                "launch: an override's identity was never probed".to_owned(),
            ));
        }
    };
    let sampler = Sampler::start(shared);
    let connected = spawned.connect(identity);
    let driver = match connected {
        Ok(driver) => driver,
        Err(error) => {
            stop_sampler(sampler, shared)?;
            return Err(failed(error));
        }
    };
    let argv = driver.argv.clone();
    let pid = driver.pid;
    let cgroup = driver.cgroup.clone();
    let endpoint = driver.url.clone();
    let sandbox = driver.sandbox;
    let identity = driver.identity().clone();
    let proof = driver.proof.clone();
    // The whole teardown — targets closed, websocket closed gracefully,
    // reader joined, child stopped — before the grant can leave the
    // slot and end the scope.
    let teardown = driver.close();
    stop_sampler(sampler, shared)?;
    {
        let mut run = interrupt::lock(shared);
        if sandbox == Some("no-sandbox-euid0") {
            run.limits.push(Limitation::SandboxDisabledAtRoot);
        }
        if !identity.verified {
            run.limits.push(Limitation::UnverifiedBrowserIdentity);
        }
    }
    Ok(json!({
        "argv": argv,
        "pid": pid,
        "cgroup": cgroup,
        "witnessed": true,
        "endpoint": endpoint,
        "close_ms": teardown.close.close_ms,
        "graceful": teardown.close.graceful,
        "exit": teardown.exit,
        "sandbox": sandbox,
        "identity": {
            "version": identity.version,
            "verified": identity.verified,
            "declaration": declaration(resolved.class, &identity),
        },
        "product": proof.get("product").cloned().unwrap_or(Value::Null),
    }))
}

/// The declaration's spelling in the run record: the class's own when
/// the identity is verified, the conservative set otherwise.
fn declaration(class: Class, identity: &Identity) -> &'static str {
    match (class, identity.verified) {
        (Class::Light, true) => "light",
        (_, true) => "full",
        (Class::Light, false) => "conservative-light",
        (_, false) => "conservative-full",
    }
}

/// The browser's home for this launch: private, outside the run tree,
/// and removed on every way out (a signal removes it as staged).
fn home_dir(runid: &str, shared: &Shared) -> Result<PathBuf, Failure> {
    let home = std::env::temp_dir().join(format!("webprobe-browser-{runid}"));
    interrupt::lock(shared).staged.push(home.clone());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&home)
        .map_err(|error| Failure::infra(format!("launch: {}: {error}", home.display())))?;
    Ok(home)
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

/// The driver's failures onto the exit table: the named backend codes
/// keep their names; everything else is an uncoded infrastructure
/// failure.
fn failed(error: DriverError) -> Failure {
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

/// The honest stop once the proof held: the browser was driven over
/// CDP and stopped, but no step executor exists yet, so no step runs.
pub(crate) fn stop_at_seam(resolved: &Resolved, grant: &str) -> Failure {
    let source = resolved.source.spelling();
    Failure::coded(
        Code::DriverUnavailable,
        format!(
            "{} ({source}, sha256 {}) launched under grant {grant} inside its scope, driven over \
             CDP and stopped; no step executor exists yet, so no step runs",
            resolved.path.display(),
            resolved.sha256
        ),
    )
}
