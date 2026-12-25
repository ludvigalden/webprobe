//! The non-chromium engines: firefox over WebDriver BiDi and webkit
//! over its remote-inspector automation protocol, both WebSocket
//! JSON-RPC over the one transport, both in the full class's scope.

pub(crate) mod bidi;
mod page;
pub(crate) mod wk;

pub use page::EnginePage;

use std::os::unix::fs::DirBuilderExt;
use std::process::Child;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_lease::Grant;

use crate::Error;
use crate::backend::{firefox, lightpanda, program, webkit};
use crate::declare::Identity;
use crate::launch::{LaunchConfig, Teardown, stop};
use crate::transport::{CLOSE_BOUND, Transport};

/// How long the engine's endpoint may take to accept its one
/// connection.
const READY_CAP: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(200);

/// How the last page a page's own navigation asked for stands.
pub(crate) enum Arrival {
    /// Still on its way.
    Coming,
    /// A document stands, or none was asked for.
    Stands,
    /// It did not load, and what the page shows is not it.
    Failed(String),
}
/// How long one protocol command may take.
pub(crate) const CALL: Duration = Duration::from_secs(10);

/// One engine a run may name beside the class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Firefox,
    Webkit,
}

impl Engine {
    pub fn spelling(self) -> &'static str {
        match self {
            Engine::Firefox => "firefox",
            Engine::Webkit => "webkit",
        }
    }
}

/// Start `engine`'s binary under `grant`: the same spawn posture and
/// cgroup witness as the class backends, a port picked below the
/// kernel's ephemeral window, and the one connection that is both the
/// readiness proof and the run's channel — webkit exits when its
/// automation client disconnects, so no probe connection may close
/// first.
pub fn start(
    grant: &Grant<'_>,
    cfg: &LaunchConfig<'_>,
    engine: Engine,
) -> Result<EngineDriver, Error> {
    let scope = grant.scope().ok_or(Error::LaunchWithoutGrant)?;
    if !cfg.mounts.is_empty() {
        return Err(Error::Protocol(
            "the engines realize no per-run policy, so a launch naming mounts cannot be an \
             engine one"
                .to_owned(),
        ));
    }
    if cfg.proxy.is_some() {
        return Err(Error::Protocol(
            "the engines declare no proxy, so a launch naming one cannot be an engine one"
                .to_owned(),
        ));
    }
    if !cfg.host_map.is_empty() || cfg.tls.is_some() {
        return Err(Error::Protocol(
            "the engines take no resolver rules and no pinned certificate, so a launch mapping \
             hostnames cannot be an engine one"
                .to_owned(),
        ));
    }
    let port = lightpanda::pick_port(&grant.id().to_string())?;
    // Both engines refuse a profile directory that does not stand
    // (firefox exits 1 naming "Could not find profile folder"), and
    // neither creates it itself: the caller names where the profile
    // lives, the launch makes sure it exists, private.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(cfg.user_data_dir)
        .map_err(|error| {
            Error::BackendLaunchFailed(format!("{}: {error}", cfg.user_data_dir.display()))
        })?;
    let args = match engine {
        Engine::Firefox => firefox::argv(port, cfg.user_data_dir),
        Engine::Webkit => webkit::argv(port, cfg.user_data_dir),
    };
    let argv = {
        let mut argv = vec![cfg.binary.to_string_lossy().into_owned()];
        argv.extend(args.iter().cloned());
        argv
    };
    let launched = program(cfg.binary, cfg.home, &args, cfg.output);
    let child = webprobe_lease::launch(grant, launched)
        .map_err(|error| Error::BackendLaunchFailed(error.to_string()))?;
    let identity = match cfg.named_identity() {
        Some(identity) => identity,
        None => {
            return Err(Error::Protocol(
                "an engine launch resolves only the managed install, which always names a \
                 version; an override was never engine-selectable"
                    .to_owned(),
            ));
        }
    };
    let pid = child.id();
    let cgroup = scope
        .cgroup_of(pid)
        .map_err(|error| Error::BackendLaunchFailed(error.to_string()))?;
    if cgroup != scope.rel() {
        let mut child = child;
        // A child that ended, or is ending, has left its scope: the
        // cgroup read witnesses nothing about where it ran. That is a
        // launch that failed, never a child outside its scope.
        if let Some(status) = webprobe_lease::Scope::ended(&mut child) {
            return Err(Error::BackendLaunchFailed(format!(
                "the child {pid} exited with {status} before its placement was witnessed"
            )));
        }
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::Protocol(format!(
            "the child {pid} runs in {cgroup}, not the grant's scope {}",
            scope.rel()
        )));
    }
    let url = match engine {
        Engine::Firefox => firefox::endpoint(port).0,
        Engine::Webkit => webkit::endpoint(port).0,
    };
    connect(child, argv, pid, cgroup, url, identity, engine)
}

/// The one connection: refused endpoints retry under the readiness
/// cap, a peer that exits once the connection stands is a crash, and
/// the proof is the engine's own first command.
fn connect(
    mut child: Child,
    argv: Vec<String>,
    pid: u32,
    cgroup: String,
    url: String,
    identity: Identity,
    engine: Engine,
) -> Result<EngineDriver, Error> {
    let address = crate::transport::endpoint_of(&url)?;
    let started = Instant::now();
    let transport = loop {
        match Transport::connect(&url, address) {
            Ok(transport) => break transport,
            Err(Error::BackendLaunchFailed(why)) => {
                if started.elapsed() >= READY_CAP {
                    return Err(Error::BackendLaunchFailed(why));
                }
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(Error::BackendLaunchFailed(format!(
                        "the engine exited with {status} before it served {address}"
                    )));
                }
                std::thread::sleep(POLL);
            }
            Err(other) => return Err(other),
        }
    };
    let proof = match engine {
        Engine::Firefox => transport.call(
            "session.new",
            json!({ "capabilities": { "alwaysMatch": {} } }),
            None,
            CALL,
        ),
        Engine::Webkit => transport.call("Playwright.enable", json!({}), None, CALL),
    };
    match proof {
        Ok(proof) => Ok(EngineDriver {
            child,
            argv,
            pid,
            cgroup,
            url,
            identity,
            proof,
            transport,
            engine,
        }),
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

/// A connected engine: its child, its transport, and what a run
/// records about both. Closing it is the whole teardown.
pub struct EngineDriver {
    child: Child,
    /// The argv as launched.
    pub argv: Vec<String>,
    pub pid: u32,
    pub cgroup: String,
    /// The websocket endpoint the proof connected to.
    pub url: String,
    identity: Identity,
    /// What the proof command answered.
    pub proof: Value,
    pub(crate) transport: Transport,
    engine: Engine,
}

impl EngineDriver {
    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The whole teardown: the websocket closed gracefully, the reader
    /// joined, then the child stopped through the signal ladder. The
    /// grant release that follows ends the scope either way.
    pub fn close(mut self) -> Teardown {
        let close = self.transport.close(CLOSE_BOUND);
        let exit = stop(&mut self.child);
        Teardown { close, exit }
    }
}

impl Drop for EngineDriver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether a load of `url` is one the browser says the end of. Of a `tel:`,
/// an `ftp:` or a scheme of an app's, neither engine says a thing.
pub(crate) fn loads(url: &str) -> bool {
    ["http:", "https:", "file:"]
        .iter()
        .any(|scheme| url.starts_with(scheme))
}
