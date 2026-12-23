//! The static server a `serve` header runs: the parent side that
//! derives a port, places the child under the grant's scope and gates
//! its readiness, and [`server`], the server the child runs.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use webprobe_lease::{Grant, Program, Stream};

pub mod server;

/// Where the kernel names its ephemeral port window; a serve port must
/// lie below it, so the kernel cannot hand the same port to a peer.
const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// The lowest port a non-root serve may bind.
const FLOOR: u16 = 1024;
/// The ports from [`FLOOR`] up that the Fetch standard blocks, since other
/// services answer there: a browser refuses to open them.
const REFUSED: [u16; 19] = [
    1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669,
    6679, 6697, 10080,
];
/// How long a stopped serve may take to exit once told to.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// One readiness probe's connect bound.
const CONNECT: Duration = Duration::from_millis(250);
/// How much of a health answer is read.
const ANSWER_MAX: usize = 64 * 1024;
/// How much of a child's stderr an error carries: its end.
const STDERR_MAX: usize = 1024;

/// Why a serve never started, or how its teardown failed. The named
/// variants map onto the exit table's serve codes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the derived serve port {port} was already held, so no serve started")]
    PortOccupied { port: u16 },
    #[error("the serve on port {port} accepted no connection within {ms} ms{why}")]
    ReadinessExpired { port: u16, ms: u64, why: String },
    #[error("the serve process exited before it was ready: {status}{why}")]
    Exited { status: String, why: String },
    #[error("the serve process exited during the run: {status}{why}")]
    Crashed { status: String, why: String },
    #[error(
        "the serve's health path {path} on port {port} answered no healthy response within {ms} ms{why}"
    )]
    Unhealthy {
        port: u16,
        path: String,
        ms: u64,
        why: String,
    },
    #[error("the serve port {port} was still held after the serve stopped")]
    PortLingering { port: u16 },
    #[error("the serve launch failed: {0}")]
    Launch(String),
    #[error("the serve child {pid} runs in {cgroup}, not the grant's scope {scope}")]
    Scope {
        pid: u32,
        cgroup: String,
        scope: String,
    },
    #[error("{PORT_RANGE}: {0}")]
    PortRange(String),
    #[error("the serve root {dir}: {why}")]
    Root { dir: PathBuf, why: String },
}

/// One `serve` header record as the run executes it.
#[derive(Clone, Debug)]
pub struct Spec {
    /// The static root, canonical and under the document root; also
    /// the port-derivation seed of the command form.
    pub dir: PathBuf,
    /// The command to spawn instead of the static server, canonical,
    /// executable and under the document root.
    pub command: Option<PathBuf>,
    /// The health path polled until it answers healthy, bounded.
    pub health: Option<String>,
    /// The header's `as` name; the origin's host label.
    pub name: String,
    /// The `Content-Security-Policy` every response carries, or none.
    pub csp: Option<String>,
}

/// A serve this run started, stopped exactly once by [`Handle::stop`].
#[derive(Debug)]
pub struct Handle {
    child: Child,
    said: Said,
    /// The header's `as` name.
    pub name: String,
    /// The served root, canonical; the command form's executable.
    pub dir: PathBuf,
    /// The spawned command, when this serve is one; `None` for the
    /// static server.
    pub command: Option<PathBuf>,
    /// The health path this serve waited on, and how long the first
    /// healthy answer took, when the header named one.
    pub health: Option<(String, u64)>,
    /// The port the derivation picked, held until the run ends.
    pub port: u16,
    /// The origin the header's `as` name binds: loopback-only
    /// `*.localhost` semantics, so the navigation host guard can admit
    /// it by default.
    pub origin: String,
    pub pid: u32,
    pub cgroup: String,
    finished: bool,
}

/// The origin host for one serve: a `*.localhost` label.
pub fn origin_host(name: &str) -> String {
    let label: String = name
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    format!(
        "{}.localhost",
        if label.is_empty() { "site" } else { &label }
    )
}

/// The port one serve of `dir` uses under `grant`: derived
/// deterministically from the grant id and the served root, below the
/// kernel's ephemeral window and past the ports browsers refuse. No
/// re-pick: the derivation is the port.
pub fn derived_port(grant_id: &str, dir: &Path) -> Result<u16, Error> {
    let text =
        std::fs::read_to_string(PORT_RANGE).map_err(|error| Error::PortRange(error.to_string()))?;
    let low = text
        .split_whitespace()
        .next()
        .and_then(|first| first.parse::<u16>().ok())
        .ok_or_else(|| Error::PortRange("no lower bound is named".to_owned()))?;
    if low <= FLOOR {
        return Err(Error::PortRange(format!("{low} leaves no window below it")));
    }
    let seed = format!("{grant_id}\0{}", dir.display());
    let mixed = fnv(seed.as_bytes());
    let span = u64::from(low - FLOOR);
    let mut port = FLOOR + u16::try_from(mixed % span).unwrap_or(0);
    while REFUSED.contains(&port) {
        port = if port + 1 < low { port + 1 } else { FLOOR };
    }
    Ok(port)
}

/// Start one serve under `grant`: derive and probe the port, place the
/// child in the grant's scope, and witness its cgroup. The static form
/// re-executes `binary` as its serve child; the command form spawns the
/// header's command, env-cleared behind the provider allowlist plus the
/// injected port, unreserved but inside the grant's budget like a
/// provider. The readiness gate is the caller's next step,
/// [`Pending::ready`], so the spawn can run under its run lock while
/// nothing slow holds that lock.
pub fn place(grant: &Grant<'_>, binary: &Path, spec: &Spec) -> Result<Pending, Error> {
    let scope = grant
        .scope()
        .ok_or_else(|| Error::Launch("the grant has no scope".to_owned()))?;
    let dir = spec.dir.canonicalize().map_err(|error| Error::Root {
        dir: spec.dir.clone(),
        why: error.to_string(),
    })?;
    let port = derived_port(&grant.id().to_string(), &dir)?;
    // Probe before bind, on both loopbacks the origin answers on: an
    // occupied port refuses by name; there is no second candidate to
    // fall back to.
    for addr in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ] {
        match TcpListener::bind(addr) {
            Ok(listener) => drop(listener),
            // A host without that loopback has nothing to occupy.
            Err(error) if loopback_absent(&error) => {}
            Err(_) => return Err(Error::PortOccupied { port }),
        }
    }
    let mut program = match &spec.command {
        Some(command) => {
            let mut program = Program::new(command)
                .env_clear()
                .env("PATH", base_env("PATH", "/usr/bin:/bin"));
            if let Some(home) = std::env::var_os("HOME") {
                program = program.env("HOME", home);
            }
            if let Some(lang) = std::env::var_os("LANG") {
                program = program.env("LANG", lang);
            }
            program.env("WEBPROBE_SERVE_PORT", port.to_string())
        }
        None => {
            let mut program = Program::new(binary)
                .arg("__serve")
                .arg("--dir")
                .arg(&dir)
                .arg("--port")
                .arg(port.to_string())
                .env_clear();
            if let Some(csp) = &spec.csp {
                program = program.arg("--csp").arg(csp);
            }
            program
        }
    };
    program = program
        .stdin(Stream::Null)
        .stdout(Stream::Null)
        .stderr(Stream::Piped);
    let mut child =
        webprobe_lease::launch(grant, program).map_err(|error| Error::Launch(error.to_string()))?;
    let pid = child.id();
    let cgroup = match scope.cgroup_of(pid) {
        Ok(cgroup) => cgroup,
        Err(why) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Launch(why.to_string()));
        }
    };
    if cgroup != scope.rel() {
        // A child that ended, or is ending, has left its scope: the
        // cgroup read witnesses nothing about where it ran. That is a
        // serve that exited before it was ready, as the gate names one,
        // never a child outside its scope.
        if let Some(status) = webprobe_lease::Scope::ended(&mut child) {
            return Err(Error::Exited {
                status: status.to_string(),
                why: Said::by(&mut child).at_end(),
            });
        }
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::Scope {
            pid,
            cgroup,
            scope: scope.rel().to_owned(),
        });
    }
    let origin = format!("http://{}:{port}", origin_host(&spec.name));
    let said = Said::by(&mut child);
    Ok(Pending {
        child,
        said,
        name: spec.name.clone(),
        dir,
        command: spec.command.clone(),
        health: spec.health.clone(),
        port,
        origin,
        pid,
        cgroup,
    })
}

/// A placed serve, waiting to be gated.
#[derive(Debug)]
pub struct Pending {
    child: Child,
    said: Said,
    name: String,
    dir: PathBuf,
    command: Option<PathBuf>,
    health: Option<String>,
    port: u16,
    origin: String,
    pid: u32,
    cgroup: String,
}

impl Pending {
    /// Wait — bounded by `readiness`, a zero bound admitting no wait —
    /// until the serve is ready: its health path answered healthy when
    /// the header named one, otherwise its port accepts a connection.
    /// Every failure stops the child.
    pub fn ready(self, readiness: Duration) -> Result<Handle, Error> {
        let mut child = self.child;
        let said = self.said;
        let port = self.port;
        let gate = match &self.health {
            Some(path) => health_gate(&mut child, &said, port, path, readiness)
                .map(|ms| Some((path.clone(), ms))),
            None => gate(&mut child, &said, port, readiness).map(|()| None),
        };
        if let Err(error) = gate {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(Handle {
            child,
            said,
            name: self.name,
            dir: self.dir,
            command: self.command,
            health: gate.ok().flatten(),
            port,
            origin: self.origin,
            pid: self.pid,
            cgroup: self.cgroup,
            finished: false,
        })
    }
}

impl Handle {
    /// Stop the serve — SIGTERM, a bounded grace, SIGKILL, always
    /// reaped — then prove the port free: nothing may accept on either
    /// loopback once the run has ended. A child that already exited
    /// crashed during the run: that is named, never passed over.
    pub fn stop(mut self) -> Result<(), Error> {
        self.finished = true;
        let port = self.port;
        if let Ok(Some(status)) = self.child.try_wait() {
            let why = self.said.at_end();
            return Err(Error::Crashed {
                status: status.to_string(),
                why,
            });
        }
        term_stop(&mut self.child);
        for addr in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ] {
            match TcpStream::connect_timeout(&addr, CONNECT) {
                Ok(_) => return Err(Error::PortLingering { port }),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Err(error) if loopback_absent(&error) => {}
                Err(_) => return Err(Error::PortLingering { port }),
            }
        }
        Ok(())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The bounded TCP-before-HTTP readiness gate: the serve is ready once
/// its port accepts a connection. A serve that exits first is named
/// with the stderr that says why; a zero bound admits no wait.
fn gate(child: &mut Child, said: &Said, port: u16, cap: Duration) -> Result<(), Error> {
    if cap.is_zero() {
        return Err(Error::ReadinessExpired {
            port,
            ms: 0,
            why: String::new(),
        });
    }
    let started = Instant::now();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let why = said.at_end();
            let _ = child.wait();
            return Err(Error::Exited {
                status: status.to_string(),
                why,
            });
        }
        if TcpStream::connect_timeout(&address, CONNECT).is_ok() {
            return Ok(());
        }
        if started.elapsed() >= cap {
            return Err(Error::ReadinessExpired {
                port,
                ms: u64::try_from(cap.as_millis()).unwrap_or(u64::MAX),
                why: said.so_far(),
            });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The bounded health gate: the serve is ready once its health path
/// answers a 2xx status on the loopback the origin binds. A serve that
/// exits first is named with the stderr that says why; a zero bound
/// admits no wait. The answer is how many ms passed before the first
/// healthy response.
fn health_gate(
    child: &mut Child,
    said: &Said,
    port: u16,
    path: &str,
    cap: Duration,
) -> Result<u64, Error> {
    if cap.is_zero() {
        return Err(Error::Unhealthy {
            port,
            path: path.to_owned(),
            ms: 0,
            why: String::new(),
        });
    }
    let started = Instant::now();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let why = said.at_end();
            let _ = child.wait();
            return Err(Error::Exited {
                status: status.to_string(),
                why,
            });
        }
        if healthy(&address, path) {
            return Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        }
        if started.elapsed() >= cap {
            return Err(Error::Unhealthy {
                port,
                path: path.to_owned(),
                ms: u64::try_from(cap.as_millis()).unwrap_or(u64::MAX),
                why: said.so_far(),
            });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One health probe: a minimal GET of `path`, healthy on a 2xx status
/// line. Any transport failure is simply not healthy yet.
fn healthy(address: &SocketAddr, path: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(address, CONNECT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(CONNECT));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        address.ip()
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0_u8; 128];
    let Ok(read) = stream.read(&mut head) else {
        return false;
    };
    // Hanging up on a server that is still answering is an error in its
    // log, once a probe, where the reason it is unhealthy should stand.
    // An answer that goes on for good is left after a moment.
    let started = Instant::now();
    let (mut rest, mut left) = ([0_u8; 4096], ANSWER_MAX);
    while started.elapsed() < CONNECT && left > 0 {
        match stream.read(&mut rest) {
            Ok(read @ 1..) => left = left.saturating_sub(read),
            _ => break,
        }
    }
    let line = String::from_utf8_lossy(&head[..read]);
    let Some(status) = line.split_whitespace().nth(1) else {
        return false;
    };
    status
        .parse::<u16>()
        .is_ok_and(|code| (200..=299).contains(&code))
}

/// One environment value, the caller's own or the fallback named.
fn base_env(name: &str, fallback: &str) -> std::ffi::OsString {
    std::env::var_os(name).unwrap_or_else(|| std::ffi::OsString::from(fallback))
}

/// SIGTERM, a bounded grace, then SIGKILL; always reaped.
fn term_stop(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let pid = libc::pid_t::try_from(child.id()).unwrap_or(0);
    // SAFETY: kill only reads its arguments; the child is not reaped,
    // so its pid cannot name another process.
    if pid > 0 && unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        let started = Instant::now();
        while started.elapsed() < STOP_GRACE {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// What a child writes to stderr, read as it comes: a server that logs
/// each request would fill the pipe otherwise, and stand still. Its end
/// is kept, where a failure says why.
#[derive(Debug)]
struct Said {
    tail: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
}

impl Said {
    fn by(child: &mut Child) -> Self {
        let tail = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&tail);
        let reader = child.stderr.take().map(|mut stderr| {
            std::thread::spawn(move || {
                let mut part = [0_u8; 4096];
                while let Ok(read @ 1..) = stderr.read(&mut part) {
                    let mut tail = kept.lock().unwrap_or_else(PoisonError::into_inner);
                    tail.extend_from_slice(&part[..read]);
                    let over = tail.len().saturating_sub(STDERR_MAX);
                    tail.drain(..over);
                }
            })
        });
        Self { tail, reader }
    }

    /// The end of what was written so far; the empty string when silent.
    fn so_far(&self) -> String {
        let tail = self.tail.lock().unwrap_or_else(PoisonError::into_inner);
        let text = String::from_utf8_lossy(&tail);
        // A tail that was cut starts inside a line, maybe inside a secret:
        // it is said from the next line on, or from the next word of a last
        // line that is longer than the tail.
        let after = |at: fn(char) -> bool| {
            let (_, rest) = text.trim_end().split_once(at)?;
            (!rest.trim().is_empty()).then_some(rest)
        };
        let text = if tail.len() < STDERR_MAX {
            text.as_ref()
        } else {
            after(|c| c == '\n')
                .or_else(|| after(|c| c.is_whitespace() || ",;\"".contains(c)))
                .unwrap_or_default()
        };
        match text.trim() {
            "" => String::new(),
            text => format!(": {text}"),
        }
    }

    /// The same, once the child is gone. A process it left behind may
    /// hold the pipe open, so the wait for the last of it is bounded.
    fn at_end(&self) -> String {
        const LAST: Duration = Duration::from_millis(500);
        let started = Instant::now();
        while self.reader.as_ref().is_some_and(|it| !it.is_finished()) && started.elapsed() < LAST {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.so_far()
    }
}

/// Whether an address could not be used because the host has no such
/// loopback at all, as a container without IPv6 has no `::1`: the
/// address family is unsupported, or the address is not the host's.
pub(crate) fn loopback_absent(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
    )
}

/// FNV-1a over the seed, the whole of it; a different construction from
/// the light backend's picker, so the two derivations walk apart.
fn fnv(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
