//! Launch: the grant places the browser, the backend names the
//! endpoint, the transport connects and proves itself with
//! `Browser.getVersion`. Each step is a separate call, so the binary
//! holds its run lock only around the spawns.

use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_lease::{Class, Grant, Stream};

use crate::Error;
use crate::attach::Owned;
use crate::backend::Readiness;
use crate::backend::{Spawned, chromium, lightpanda, program};
use crate::declare::Identity;
use crate::hostmap::HostRule;
use crate::protocol::Command;
use crate::protocol::target::CloseTargetParams;
use crate::session::{CALL_TIMEOUT, Place, Session};
use crate::tlsfront::TlsFront;
use crate::transport::{CLOSE_BOUND, CloseReport, Transport};

/// How long the endpoint may take to become connectable.
const READY_CAP: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// How long the `--version` form may run.
const VERSION_CAP: Duration = Duration::from_secs(30);
/// How much of a `--version` line is read.
const VERSION_MAX: u64 = 4096;
/// How long a stopped browser may take to exit once told to.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// What a launch needs: the resolved binary, its class, the staged home
/// (0o700, the caller's to create and remove), the user-data-dir the
/// browser runs its profile in (a fresh per-run directory or a reused
/// caller path, both the caller's to place), the unpacked extension
/// directory to load when the document named one, the version the
/// resolution named, when it named one, the bind mounts of a
/// realized per-run policy, empty for a run that realized none, the
/// hostnames the browser resolves to loopback, empty for a run that
/// maps none, and the run's TLS front, when some of those hostnames are
/// reached over TLS it terminates: the launch routes them to the
/// front's listeners and pins the front's leaf, and nothing else.
pub struct LaunchConfig<'a> {
    pub binary: &'a Path,
    pub class: Class,
    pub home: &'a Path,
    pub user_data_dir: &'a Path,
    pub extension: Option<&'a Path>,
    pub version: Option<&'a str>,
    pub mounts: &'a [(std::path::PathBuf, std::path::PathBuf)],
    pub host_map: &'a [HostRule],
    pub tls: Option<&'a TlsFront>,
    /// The browser process's proxy, when the document declared one.
    /// Chromium and lightpanda take it; the engines refuse the launch.
    pub proxy: Option<ProxyLaunch<'a>>,
    /// The file the browser's standard output and error both land in,
    /// written by the child directly; `None` discards them. The caller
    /// keeps it open through the launch and owns what becomes of it.
    pub output: Option<&'a std::fs::File>,
    /// Whether the browser is left to report itself as automated: the
    /// launch then adds no switch that hides it, which is what a run
    /// with `--declared-automation` asks for. `false` adds
    /// `--disable-blink-features=AutomationControlled`.
    pub automation_reported: bool,
}

/// The proxy a chromium or lightpanda launch is given: its `scheme://host:port`
/// without userinfo, and the hosts that go direct. A credential is
/// never part of it: it reaches the browser over the debug connection,
/// never on the command line.
#[derive(Clone, Copy, Debug)]
pub struct ProxyLaunch<'a> {
    pub url: &'a str,
    pub bypass: Option<&'a str>,
}

impl LaunchConfig<'_> {
    /// The identity a resolved version names, when the resolution named
    /// one; an override resolves its `--version` line instead.
    pub fn named_identity(&self) -> Option<Identity> {
        self.version
            .map(|version| Identity::of(self.class, version))
    }
}

/// Start the backend under `grant`: the child joins the grant's scope
/// before its program runs, and its cgroup is witnessed against the
/// scope. A grant without a scope refuses. (Named `start`, not
/// `spawn`, so the launch-seam scan keeps every process start inside
/// the lease's one `launch`.)
pub fn start(grant: &Grant<'_>, cfg: &LaunchConfig<'_>) -> Result<Spawned, Error> {
    let scope = grant.scope().ok_or(Error::LaunchWithoutGrant)?;
    let (args, sandbox, readiness) = match cfg.class {
        Class::Light => {
            if !cfg.mounts.is_empty() {
                return Err(Error::Protocol(
                    "the light class realizes no per-run policy, so a launch naming mounts \
                     cannot be a light one"
                        .to_owned(),
                ));
            }
            if !cfg.host_map.is_empty() || cfg.tls.is_some() {
                return Err(Error::Protocol(
                    "the light class takes no resolver rules and no pinned certificate, so a \
                     launch mapping hostnames cannot be a light one"
                        .to_owned(),
                ));
            }
            let port = lightpanda::pick_port(&grant.id().to_string())?;
            // An override's identity is probed beside the launch, not
            // before it, so only a named identity can earn the flag.
            let timezone = cfg.named_identity().is_some_and(|identity| {
                identity
                    .declaration(Class::Light)
                    .support(webprobe_plan::Capability::EmulationTimezone)
                    == webprobe_plan::Support::Yes
            });
            (
                lightpanda::argv(port, cfg.proxy, timezone)?,
                None,
                Readiness::FixedPort(port),
            )
        }
        _ => {
            crate::hostmap::distinct(cfg.host_map).map_err(Error::Protocol)?;
            // A front's hosts resolve onto its listeners, and its leaf
            // is the one certificate pinned; a front whose hosts no
            // rule maps pins nothing it could route to, and is refused.
            let rules = match cfg.tls {
                Some(front) => {
                    front.covers(cfg.host_map).map_err(Error::Protocol)?;
                    front.browser_rules(cfg.host_map)
                }
                None => cfg.host_map.to_vec(),
            };
            let (args, sandbox) = chromium::argv(
                cfg.user_data_dir,
                cfg.extension,
                &rules,
                cfg.tls.map(TlsFront::spki),
                cfg.proxy,
                cfg.automation_reported,
            );
            (
                args,
                sandbox,
                Readiness::PortFile(cfg.user_data_dir.to_path_buf()),
            )
        }
    };
    // The record's argv names the program; the launch takes the args.
    let argv = {
        let mut argv = vec![cfg.binary.to_string_lossy().into_owned()];
        argv.extend(args.iter().cloned());
        argv
    };
    let mut launched = program(cfg.binary, cfg.home, &args, cfg.output).mounts(cfg.mounts.to_vec());
    if cfg.class == Class::Light {
        // Lightpanda reports usage to its vendor unless told not to: a
        // request no document asked for, sent from the test host.
        launched = launched.env("LIGHTPANDA_DISABLE_TELEMETRY", "true");
        // The proxy's bypass rides libcurl's NO_PROXY: the declared
        // entries in curl's form and loopback, which is always direct.
        // The program's environment is otherwise cleared, so no proxy of
        // the host's own reaches the browser.
        if let Some(proxy) = cfg.proxy {
            launched = launched.env("NO_PROXY", lightpanda::no_proxy(proxy)?);
        }
    }
    let child = webprobe_lease::launch(grant, launched)
        .map_err(|error| Error::BackendLaunchFailed(error.to_string()))?;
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
    Ok(Spawned {
        child,
        argv,
        pid,
        cgroup,
        sandbox,
        readiness,
        retry: matches!(cfg.class, Class::Light),
        url: String::new(),
        class: cfg.class,
    })
}

/// A version child under the same grant, for a binary the resolution
/// could not name (an override). Waited outside any lock.
pub struct VersionProbe {
    child: Child,
}

impl VersionProbe {
    /// Wait for the line, bounded: one line, a clean exit.
    pub fn line(mut self) -> Result<String, Error> {
        let status = wait_bounded(&mut self.child, VERSION_CAP)?;
        let mut bytes = Vec::new();
        if let Some(stdout) = self.child.stdout.take() {
            let _ = stdout.take(VERSION_MAX + 1).read_to_end(&mut bytes);
        }
        let line = String::from_utf8_lossy(&bytes).trim().to_owned();
        if !status.success() {
            return Err(Error::BackendLaunchFailed(format!(
                "the version form exited with {status}"
            )));
        }
        if line.is_empty() || line.lines().count() != 1 || line.len() as u64 > VERSION_MAX {
            return Err(Error::BackendLaunchFailed(format!(
                "the version form printed {line:?}, not one version line"
            )));
        }
        Ok(line)
    }
}

/// Start the version child under `grant`. Chromium answers `--version`;
/// lightpanda answers its `version` subcommand (it rejects `--version`
/// outright), and that line is the only channel that names a nightly's
/// revision.
pub fn version_probe(grant: &Grant<'_>, cfg: &LaunchConfig<'_>) -> Result<VersionProbe, Error> {
    grant.scope().ok_or(Error::LaunchWithoutGrant)?;
    let argv = [match cfg.class {
        Class::Light => "version".to_owned(),
        _ => "--version".to_owned(),
    }];
    let form = program(cfg.binary, cfg.home, &argv, None).stdout(Stream::Piped);
    let child = webprobe_lease::launch(grant, form)
        .map_err(|error| Error::BackendLaunchFailed(error.to_string()))?;
    Ok(VersionProbe { child })
}

impl Spawned {
    /// The endpoint once the backend can name it. Chromium names its
    /// port in a file once it binds; lightpanda's port was picked
    /// before the launch.
    pub fn endpoint(&mut self) -> Result<(String, SocketAddr), Error> {
        match &self.readiness {
            Readiness::PortFile(profile) => {
                let child = &mut self.child;
                // The port file lands inside the profile directory
                // itself.
                chromium::endpoint(&profile.join("DevToolsActivePort"), &mut || {
                    child.try_wait().ok().flatten()
                })
            }
            Readiness::FixedPort(port) => Ok(lightpanda::endpoint(*port)),
        }
    }

    /// Connect and prove the connection with `Browser.getVersion`. A
    /// refused endpoint is retried under the readiness cap (the light
    /// backend starts slower than it listens); once the TCP connection
    /// stands, a peer that ends is a crash. A failed connect stops the
    /// child.
    pub fn connect(mut self, identity: Identity) -> Result<Driver, Error> {
        let outcome = self.connect_and_prove();
        match outcome {
            Ok((transport, proof)) => Ok(Driver {
                transport,
                child: Some(self.child),
                argv: self.argv,
                pid: self.pid,
                cgroup: self.cgroup,
                url: self.url,
                sandbox: self.sandbox,
                identity,
                class: self.class,
                targets: Vec::new(),
                contexts: Vec::new(),
                owned: None,
                proof,
                finished: false,
            }),
            Err(error) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                Err(error)
            }
        }
    }

    /// The connect and its `Browser.getVersion` proof, leaving the
    /// endpoint on the spawned browser for the record.
    fn connect_and_prove(&mut self) -> Result<(Transport, Value), Error> {
        let (url, address) = self.endpoint()?;
        self.url = url;
        let waited = Instant::now();
        let transport = loop {
            match Transport::connect(&self.url, address) {
                Ok(transport) => break transport,
                Err(Error::BackendLaunchFailed(why)) => {
                    if !self.retry || waited.elapsed() >= READY_CAP {
                        return Err(Error::BackendLaunchFailed(why));
                    }
                    if let Ok(Some(status)) = self.child.try_wait() {
                        return Err(Error::BackendLaunchFailed(format!(
                            "the browser exited with {status} before it served {address}"
                        )));
                    }
                    std::thread::sleep(POLL);
                }
                Err(other) => return Err(other),
            }
        };
        let proof = transport.call(
            "Browser.getVersion",
            json!({}),
            None,
            Duration::from_secs(5),
        )?;
        Ok((transport, proof))
    }
}

/// A connected browser: its transport, its child, and what a run
/// records about both. Closing it is the whole teardown.
pub struct Driver {
    transport: Transport,
    /// The browser process webprobe started; `None` for one it attached
    /// to, which nothing here may stop.
    child: Option<Child>,
    /// The argv as launched.
    pub argv: Vec<String>,
    pub pid: u32,
    pub cgroup: String,
    /// The websocket endpoint the proof connected to.
    pub url: String,
    /// The chromium sandbox posture, chromium only.
    pub sandbox: Option<&'static str>,
    identity: Identity,
    class: Class,
    targets: Vec<String>,
    /// The browser contexts created and not disposed yet.
    contexts: Vec<String>,
    /// For an attached browser, every target of its own that is open.
    owned: Option<Owned>,
    /// What `Browser.getVersion` answered.
    pub proof: Value,
    finished: bool,
}

impl Driver {
    /// A driver over a browser webprobe did not start.
    pub(crate) fn attached(
        transport: Transport,
        url: String,
        owned: Owned,
        identity: Identity,
        proof: Value,
    ) -> Self {
        Self {
            owned: Some(owned),
            transport,
            child: None,
            argv: Vec::new(),
            pid: 0,
            cgroup: String::new(),
            url,
            sandbox: None,
            identity,
            class: Class::Full,
            targets: Vec::new(),
            contexts: Vec::new(),
            proof,
            finished: false,
        }
    }

    /// Whether the browser is one webprobe attached to.
    pub fn is_attached(&self) -> bool {
        self.owned.is_some()
    }

    /// The targets of an attached browser that are this run's to close,
    /// for a run that ends out of turn; `None` for a launched browser,
    /// which ends with its scope.
    pub fn owned(&self) -> Option<Owned> {
        self.owned.clone()
    }

    fn own(&mut self, target: &str) {
        self.targets.push(target.to_owned());
        if let Some(owned) = &self.owned {
            owned.add(target);
        }
    }

    fn disown(&mut self, target: &str) {
        self.targets.retain(|known| known != target);
        if let Some(owned) = &self.owned {
            owned.remove(target);
        }
    }

    /// What the identity allows this binary to declare.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Whether a light launch let CDP override the time zone: a build
    /// launched without the flag answers the override and ignores it.
    pub fn light_timezone(&self) -> bool {
        self.class == Class::Light
            && self
                .argv
                .iter()
                .any(|arg| arg == crate::backend::lightpanda::TIMEZONE_FLAG)
    }

    /// The class the resolution launched this binary under; it picks
    /// the mechanism, never the declaration, which the identity owns.
    pub fn class(&self) -> Class {
        self.class
    }

    /// The declared capability set for this binary.
    pub fn capabilities(&self) -> webprobe_plan::Declaration {
        self.identity.declaration(self.class)
    }

    /// The network counter's reading, where the declared capability
    /// set says counting stands for this binary; `None` otherwise, so
    /// an engine that reports no network events never reads as zero.
    pub fn net_counts(&self) -> Option<crate::netcount::NetCounts> {
        (self
            .capabilities()
            .support(webprobe_plan::Capability::NetworkCounters)
            == webprobe_plan::Support::Yes)
            .then(|| self.transport.net_counts())
    }

    /// Attach a new target inside `context` (a browser context id) and
    /// enable its domains.
    pub fn attach(&mut self, url: &str, context: Option<&str>) -> Result<Session, Error> {
        // In a browser somebody is using, a new tab opens behind the one
        // they look at, in the profile the run began in. The target is
        // owned before it is set up, so a set-up that fails still leaves
        // nothing open.
        let create = |context, place| crate::session::create(&self.transport, url, context, place);
        let target = match &self.owned {
            Some(owned) => {
                let context = context.or(owned.profile());
                owned
                    .open(|| create(context, Place::Behind))
                    .map_err(|error| owned.elsewhere(error))?
            }
            None => create(context, Place::Any)?,
        };
        self.own(&target);
        let session = crate::session::attach_existing(&self.transport, &target, self.class)?;
        if self.owned.is_some() {
            let (awake, on) = crate::session::AWAKE;
            session.call(awake, json!({ on: true }))?;
            crate::files::Files::listen(&session)?;
            crate::files::Files::quiet(&session)?;
        }
        Ok(session)
    }

    /// Count a target the browser opened on its own (a popup webprobe
    /// set up) among the ones the teardown closes.
    pub(crate) fn adopt_target(&mut self, target: &str) {
        self.own(target);
    }

    /// Close one target by id, whether or not a session is attached.
    pub fn close_target_id(&mut self, target: &str) -> Result<(), Error> {
        close_target(&self.transport, target)?;
        self.disown(target);
        Ok(())
    }

    /// Whether the browser process was launched with a proxy of the
    /// document's own.
    pub fn launch_proxy(&self) -> bool {
        self.argv
            .iter()
            .any(|word| word.starts_with("--proxy-server") || word == "--http-proxy")
    }

    /// Whether this is the full class's browser.
    pub fn is_full(&self) -> bool {
        matches!(self.class, Class::Full)
    }

    /// Create a browser context and return its id; `proxy`, a proxy
    /// server and its bypass list, sends the context's network through it.
    pub fn create_context(&mut self, proxy: Option<(String, String)>) -> Result<String, Error> {
        let (proxy_server, proxy_bypass_list) = match proxy {
            Some((server, bypass)) => (Some(server), Some(bypass)),
            None => (None, None),
        };
        let params = serde_json::to_value(&crate::protocol::target::CreateBrowserContextParams {
            proxy_server,
            proxy_bypass_list,
            // Left behind by a run that was killed, a context of its own
            // would stay in an attached browser until that one ends.
            dispose_on_detach: self.owned.is_some().then_some(true),
            ..Default::default()
        })
        .map_err(|error| Error::Protocol(format!("Target.createBrowserContext: {error}")))?;
        let created = self.transport.call(
            <crate::protocol::target::CreateBrowserContextParams as Command>::METHOD,
            params,
            None,
            CALL_TIMEOUT,
        )?;
        let context = created
            .get("browserContextId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::Protocol("Target.createBrowserContext named no browser context".to_owned())
            })?;
        self.contexts.push(context.clone());
        if let Some(owned) = &self.owned {
            owned.add_context(&context)?;
            // Its window opens with a blank tab in front, which the pages
            // stand behind.
            owned.open(|| {
                let front = "about:blank";
                crate::session::create(&self.transport, front, Some(&context), Place::Window)
            })?;
        }
        Ok(context)
    }

    /// Dispose a browser context; its targets end with it.
    pub fn dispose_context(&mut self, context: &str) -> Result<(), Error> {
        if let Some(owned) = &self.owned {
            owned.remove_context(context);
        }
        let params = serde_json::to_value(&crate::protocol::target::DisposeBrowserContextParams {
            browser_context_id: context.to_owned(),
        })
        .map_err(|error| Error::Protocol(format!("Target.disposeBrowserContext: {error}")))?;
        self.transport.call(
            <crate::protocol::target::DisposeBrowserContextParams as Command>::METHOD,
            params,
            None,
            CALL_TIMEOUT,
        )?;
        self.contexts.retain(|known| known != context);
        Ok(())
    }

    /// Whether the browser still has a session's target.
    pub(crate) fn stands(&self, session: &Session) -> bool {
        let params = json!({ "targetId": session.target_id });
        self.transport
            .call("Target.getTargetInfo", params, None, CALL_TIMEOUT)
            .is_ok()
    }

    /// Close one target; the session ends with it.
    pub fn close_target(&mut self, session: &Session) -> Result<(), Error> {
        let closed = close_target(&self.transport, &session.target_id);
        closed.or_else(gone_is_closed)?;
        self.disown(&session.target_id);
        Ok(())
    }

    /// The transport, for callers that need a raw call or a
    /// subscription.
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    /// The whole teardown, in order: close every target, ask the
    /// browser to close itself gracefully (a chromium that is merely
    /// signalled exits without flushing its profile, so a reused
    /// profile would lose its jar), close the websocket gracefully and
    /// join the reader, then stop the child. Each step is bounded; a
    /// step that fails does not stop the next, because the caller's
    /// grant release — which ends the whole scope — must still find
    /// this teardown done. Release happens after this returns.
    pub fn close(mut self) -> Teardown {
        self.finished = true;
        if self.owned.is_none() {
            while let Some(target) = self.targets.pop() {
                let _ = close_target(&self.transport, &target);
            }
        }
        let Some(mut child) = self.child.take() else {
            // Not ours to end: the contexts and tabs opened here go, the
            // connection closes, and the browser is left as it was.
            if let Some(owned) = &self.owned {
                owned.release();
            }
            for context in std::mem::take(&mut self.contexts) {
                let _ = self.dispose_context(&context);
            }
            let close = self.transport.close(CLOSE_BOUND);
            return Teardown { close, exit: None };
        };
        if self.class != Class::Light {
            let _ = self.transport.call(
                "Browser.close",
                serde_json::json!({}),
                None,
                Duration::from_secs(5),
            );
            // The graceful close flushes the profile; the wait for it
            // is bounded, and the signal path below still ends a
            // browser that ignored the request.
            let started = Instant::now();
            while started.elapsed() < STOP_GRACE {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    _ => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        }
        let close = self.transport.close(CLOSE_BOUND);
        let exit = stop(&mut child);
        Teardown { close, exit }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(owned) = &self.owned {
            owned.release();
        }
    }
}

/// A page that closed itself is closed.
pub(crate) fn gone_is_closed(error: Error) -> Result<(), Error> {
    match error {
        Error::Protocol(why) if why.contains("No target with given id") => Ok(()),
        other => Err(other),
    }
}

fn close_target(transport: &Transport, target: &str) -> Result<(), Error> {
    close_target_within(transport, target, Duration::from_secs(5))
}

pub(crate) fn close_target_within(
    transport: &Transport,
    target: &str,
    within: Duration,
) -> Result<(), Error> {
    let params = CloseTargetParams {
        target_id: target.to_owned(),
    };
    let params = serde_json::to_value(&params)
        .map_err(|error| Error::Protocol(format!("{}: {error}", CloseTargetParams::METHOD)))?;
    transport.call(CloseTargetParams::METHOD, params, None, within)?;
    Ok(())
}

/// How the teardown ended.
pub struct Teardown {
    /// The websocket close handshake.
    pub close: CloseReport,
    /// The child's exit code once stopped.
    pub exit: Option<i32>,
}

/// SIGTERM, a bounded grace, then SIGKILL; always reaped.
pub(crate) fn stop(child: &mut Child) -> Option<i32> {
    if let Ok(Some(status)) = child.try_wait() {
        return status.code();
    }
    let pid = libc::pid_t::try_from(child.id()).unwrap_or(0);
    // SAFETY: kill only reads its arguments; the child is not reaped,
    // so its pid cannot name another process.
    if pid > 0 && unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        let started = Instant::now();
        while started.elapsed() < STOP_GRACE {
            if let Ok(Some(status)) = child.try_wait() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = child.kill();
    child.wait().ok().and_then(|status| status.code())
}

/// Wait for the child, bounded.
fn wait_bounded(child: &mut Child, cap: Duration) -> Result<std::process::ExitStatus, Error> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() >= cap => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::BackendLaunchFailed(format!(
                    "the version form did not finish within {} ms",
                    cap.as_millis()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => return Err(Error::BackendCrashed(error.to_string())),
        }
    }
}
