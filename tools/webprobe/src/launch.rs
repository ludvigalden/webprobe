//! The leased launch proof: the resolved binary starts once under the
//! run's grant, its cgroup is checked against the grant's scope, and
//! it is stopped and reaped. Without a driver a run ends here.

use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_lease::{Class, Program, Stream};
use webprobe_report::Code;

use crate::browsers::resolve::Resolved;
use crate::interrupt::{self, Shared};
use crate::lease::{self, Sampler, Slot};
use crate::{Failure, Terminal};

/// How long the version form may run, and how long a server may take
/// to accept a connection, before the launch is refused.
const START_TIMEOUT_MS: u64 = 30_000;
const POLL_MS: u64 = 20;
/// How long a stopped server may take to exit before it is killed.
const STOP_GRACE_MS: u64 = 5_000;
const OUTPUT_MAX_BYTES: u64 = 4096;

/// Launch `resolved` under the run's held grant and stop it again. The
/// launch record is written into the run record whether or not the
/// proof held.
pub(crate) fn prove(
    resolved: &Resolved,
    runid: &str,
    shared: &Shared,
    emitter: &mut Terminal,
) -> Result<Value, Failure> {
    let home = home_dir(runid, shared)?;
    let program = Program::new(&resolved.path)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .stdin(Stream::Null)
        .stderr(Stream::Null);
    let proved = match resolved.class {
        Class::Light => serve(resolved, program, shared),
        _ => version(resolved, program, shared),
    };
    let removed = fs::remove_dir_all(&home);
    interrupt::lock(shared).staged.retain(|dir| *dir != home);
    flush(shared, emitter);
    let record = proved?;
    removed.map_err(|error| Failure::infra(format!("launch: {}: {error}", home.display())))?;
    Ok(record)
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

/// Full: the version form, waited for, and its one line read back.
fn version(resolved: &Resolved, program: Program, shared: &Shared) -> Result<Value, Failure> {
    let argv = ["--version"];
    let program = program.args(argv).stdout(Stream::Piped);
    let (mut child, witness) = launched(program, shared)?;
    let sampler = Sampler::start(shared);
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if started.elapsed() >= Duration::from_millis(START_TIMEOUT_MS) => {
                break Err(failed(format!(
                    "`{} --version` did not finish within {START_TIMEOUT_MS} ms",
                    resolved.path.display()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(POLL_MS)),
            Err(error) => break Err(failed(format!("waiting for the browser: {error}"))),
        }
    };
    let status = match status {
        Ok(status) => status,
        Err(failure) => {
            reap(&mut child);
            stop_sampler(sampler, shared)?;
            return Err(failure);
        }
    };
    stop_sampler(sampler, shared)?;
    let mut output = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(OUTPUT_MAX_BYTES + 1)
            .read_to_end(&mut output)
            .map_err(|error| failed(format!("reading the version line: {error}")))?;
    }
    let line = String::from_utf8(output)
        .map_err(|_| failed("the version line is not UTF-8".to_owned()))?;
    let line = line.trim();
    if !status.success() {
        return Err(failed(format!("`--version` exited with {status}")));
    }
    if line.is_empty() || line.lines().count() != 1 || line.len() as u64 > OUTPUT_MAX_BYTES {
        return Err(failed(format!(
            "`--version` printed {line:?}, not one version line"
        )));
    }
    if let Some(version) = resolved.version()
        && !line.split_whitespace().any(|token| token == version)
    {
        return Err(failed(format!(
            "`--version` printed {line:?}, which does not name the installed {version}"
        )));
    }
    Ok(json!({
        "argv": argv,
        "pid": witness.pid,
        "cgroup": witness.cgroup,
        "witnessed": true,
        "output": line,
        "exit": status.code(),
    }))
}

/// Light: the CDP server on a loopback port, waited for until it
/// accepts a connection, then stopped at the seam.
fn serve(resolved: &Resolved, program: Program, shared: &Shared) -> Result<Value, Failure> {
    let port = free_port()?;
    let port_text = port.to_string();
    let argv = ["serve", "--host", "127.0.0.1", "--port", port_text.as_str()];
    let program = program.args(argv).stdout(Stream::Null);
    let (mut child, witness) = launched(program, shared)?;
    let sampler = Sampler::start(shared);
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let started = Instant::now();
    let ready = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break Err(failed(format!(
                    "`{} serve` exited with {status} before it accepted a connection",
                    resolved.path.display()
                )));
            }
            Ok(None) => {}
            Err(error) => break Err(failed(format!("waiting for the browser: {error}"))),
        }
        if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok() {
            break Ok(started.elapsed().as_millis() as u64);
        }
        if started.elapsed() >= Duration::from_millis(START_TIMEOUT_MS) {
            break Err(failed(format!(
                "`{} serve` accepted no connection on {address} within {START_TIMEOUT_MS} ms",
                resolved.path.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(POLL_MS));
    };
    // Stopped at the seam whatever happened: no driver will connect.
    let stopped = stop(&mut child);
    stop_sampler(sampler, shared)?;
    let ready_ms = ready?;
    Ok(json!({
        "argv": argv,
        "pid": witness.pid,
        "cgroup": witness.cgroup,
        "witnessed": true,
        "ready_ms": ready_ms,
        "stopped": stopped,
    }))
}

/// Where the launched child stood the moment it started.
struct Witness {
    pid: u32,
    cgroup: String,
}

/// Launch under the held grant and check that the child is in the
/// grant's scope. The child joined the scope before its program ran,
/// and is not reaped until this check, so its cgroup is still readable
/// even when it has already exited.
fn launched(program: Program, shared: &Shared) -> Result<(Child, Witness), Failure> {
    let run = interrupt::lock(shared);
    let Slot::Granted(holding) = &run.lease else {
        return Err(Failure::infra(
            "launch: no grant is held for the launch".to_owned(),
        ));
    };
    let scope = holding
        .grant
        .scope()
        .map(|scope| scope.rel().to_owned())
        .ok_or_else(|| Failure::infra("launch: the grant has no scope".to_owned()))?;
    let mut child =
        webprobe_lease::launch(&holding.grant, program).map_err(lease::lease_failure)?;
    drop(run);
    let pid = child.id();
    let cgroup = match read_cgroup(pid) {
        Ok(cgroup) => cgroup,
        Err(why) => {
            reap(&mut child);
            return Err(Failure::infra(format!("launch: the child's cgroup: {why}")));
        }
    };
    if cgroup != scope {
        reap(&mut child);
        return Err(Failure::infra(format!(
            "launch: the child {pid} runs in {cgroup}, not the grant's scope {scope}"
        )));
    }
    Ok((child, Witness { pid, cgroup }))
}

/// The unified-hierarchy path of `pid`, from `/proc/<pid>/cgroup`.
fn read_cgroup(pid: u32) -> Result<String, String> {
    let path = Path::new("/proc").join(pid.to_string()).join("cgroup");
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut unified = text.lines().filter_map(|line| line.strip_prefix("0::"));
    match (unified.next(), unified.next()) {
        (Some(rel), None) => Ok(rel.to_owned()),
        _ => Err(format!("{} has no single unified entry", path.display())),
    }
}

/// A loopback port nothing listens on at the moment of asking.
fn free_port() -> Result<u16, Failure> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|error| Failure::infra(format!("launch: a loopback port: {error}")))
}

/// SIGTERM, a bounded grace, then SIGKILL; always reaped. Returns how
/// the child ended.
fn stop(child: &mut Child) -> String {
    if let Ok(Some(status)) = child.try_wait() {
        return describe(status);
    }
    let pid = libc::pid_t::try_from(child.id()).unwrap_or(0);
    // SAFETY: kill has no memory preconditions; the child is not yet
    // reaped, so its pid cannot name another process.
    if pid > 0 && unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(STOP_GRACE_MS) {
            if let Ok(Some(status)) = child.try_wait() {
                return describe(status);
            }
            std::thread::sleep(Duration::from_millis(POLL_MS));
        }
    }
    let _ = child.kill();
    child
        .wait()
        .map_or_else(|error| error.to_string(), describe)
}

fn describe(status: ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit {code}"),
        (None, Some(signal)) => format!("signal {signal}"),
        _ => status.to_string(),
    }
}

/// Kill and reap a child whose launch is being refused.
fn reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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

fn failed(why: String) -> Failure {
    Failure::coded(Code::BackendLaunchFailed, why)
}

/// The honest stop once the proof held: nothing executes without a
/// driver, so the run is infrastructure-incomplete by name.
pub(crate) fn stop_at_seam(resolved: &Resolved, grant: &str) -> Failure {
    let source = resolved.source.spelling();
    Failure::coded(
        Code::DriverUnavailable,
        format!(
            "{} ({source}, sha256 {}) launched under grant {grant} inside its scope and was \
             stopped; no driver exists yet, so no step runs",
            resolved.path.display(),
            resolved.sha256
        ),
    )
}
