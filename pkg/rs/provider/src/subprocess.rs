//! The subprocess transport: one lazily started provider process per
//! name per run, the wire over its stdin and stdout, its stderr
//! captured to the run's logs through the caller's redaction scrubber.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout};
use std::time::{Duration, Instant};

use webprobe_lease::{Program, Stream};

use crate::manifest::Manifest;
use crate::wire;
use crate::{Call, Host, Outcome};

/// How long the provider may take to speak its hello.
const HELLO_CAP: Duration = Duration::from_secs(5);

/// The most bytes one wire line may hold, mirroring the document cap.
const LINE_CAP: usize = 16 * 1024 * 1024;

/// How long a killed provider may take to die once told to.
const KILL_GRACE: Duration = Duration::from_secs(2);

/// The one spawn: a provider starts under the run's grant, inside its
/// scope, like the browser does. The binary implements this against
/// its held grant; nothing else turns a program into a process.
pub trait Launcher {
    fn launch(&self, program: Program) -> Result<Child, String>;
}

/// The manifest-served subprocess host: every call goes to the one
/// process a provider name holds, started on its first call. The
/// launcher borrows the caller's grant scope for the host's life.
pub struct Subprocess<'l> {
    manifest: Manifest,
    launcher: Box<dyn Launcher + 'l>,
    /// The run tree's `logs` directory, where provider stderr lands.
    logs: PathBuf,
    /// The value-redaction scrubber the caller shares; applied to the
    /// captured stderr when the run ends.
    redact: Box<dyn Fn(&mut String)>,
    running: BTreeMap<String, Running>,
    next: u64,
}

struct Running {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    /// The provider's declared ops, off its hello.
    ops: Vec<String>,
    /// Bytes read past the last complete line.
    buffer: Vec<u8>,
}

impl<'l> Subprocess<'l> {
    /// The host over one validated manifest. `redact` scrubs captured
    /// stderr before anyone reads the log artifact.
    pub fn new(
        manifest: Manifest,
        launcher: Box<dyn Launcher + 'l>,
        logs: PathBuf,
        redact: Box<dyn Fn(&mut String)>,
    ) -> Self {
        Self {
            manifest,
            launcher,
            logs,
            redact,
            running: BTreeMap::new(),
            next: 0,
        }
    }

    /// The manifest's declared names.
    pub fn names(&self) -> Vec<String> {
        self.manifest.names()
    }

    /// End of run: each provider's stdin closes (the protocol's end),
    /// a bounded grace passes, then the kill ladder; every captured
    /// stderr log passes the redaction scrubber in place.
    pub fn finish(&mut self) {
        let names: Vec<String> = self.running.keys().cloned().collect();
        for name in names {
            self.stop(&name, true);
        }
        let logs = self.logs.clone();
        let _ = fs::create_dir_all(&logs);
        let mut seen: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&logs).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_name().to_string_lossy().starts_with("provider-")
                && path.is_file()
                && !seen.contains(&path)
            {
                seen.push(path.clone());
                scrub(&path, &self.redact);
            }
        }
    }

    /// Stop one provider's process: stdin closed, a grace for an
    /// orderly exit (or a SIGTERM when the call timed out), then
    /// SIGKILL.
    fn stop(&mut self, name: &str, term: bool) {
        let Some(mut running) = self.running.remove(name) else {
            return;
        };
        running.stdin.take();
        if term {
            let pid = running.child.id() as i32;
            // SAFETY: a plain signal number.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        let deadline = Instant::now() + KILL_GRACE;
        while Instant::now() < deadline {
            match running.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        let _ = running.child.kill();
        let _ = running.child.wait();
    }

    /// Start one provider's process and take its hello.
    fn start(&mut self, name: &str) -> Result<Running, String> {
        let Some(decl) = self.manifest.get(name) else {
            return Err(format!(
                "the provider `{name}` is in no manifest the run accepted; vet refused this \
                 document, so dispatch never sees it"
            ));
        };
        fs::create_dir_all(&self.logs)
            .map_err(|error| format!("{}: {error}", self.logs.display()))?;
        let log_path = self.logs.join(format!("provider-{name}.log"));
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|error| format!("{}: {error}", log_path.display()))?;
        let mut program = Program::new(&decl.program).args(decl.args.iter().cloned());
        program = program
            .env_clear()
            .env("PATH", base_env("PATH", "/usr/bin:/bin"));
        if let Some(home) = std::env::var_os("HOME") {
            program = program.env("HOME", home);
        }
        if let Some(lang) = std::env::var_os("LANG") {
            program = program.env("LANG", lang);
        }
        for passed in &decl.env_pass {
            if let Some(value) = std::env::var_os(passed) {
                program = program.env(passed, value);
            }
        }
        program = program
            .stdin(Stream::Piped)
            .stdout(Stream::Piped)
            .stderr_file(&log);
        let spawned = self
            .launcher
            .launch(program)
            .map_err(|why| format!("starting {} failed: {why}", decl.program.display()))?;
        let mut child = spawned;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "the provider's stdout is not connected".to_owned())?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "the provider's stdin is not connected".to_owned())?;
        // The log's descriptor closes here: the child holds its own
        // dup as stderr, and the log file stays on disk.
        drop(log);
        let mut running = Running {
            child,
            stdin: Some(stdin),
            stdout,
            ops: Vec::new(),
            buffer: Vec::new(),
        };
        // The provider speaks first; no hello inside the cap is an
        // unreachable provider, never a skipped call.
        let no_hello = || {
            format!(
                "the provider `{name}` said no hello within {} s",
                HELLO_CAP.as_secs()
            )
        };
        let hello = read_line(&mut running, Instant::now() + HELLO_CAP)
            .map_err(|why| format!("the provider `{name}` said no hello: {why}"))
            .and_then(|line| line.ok_or_else(no_hello))
            .map_err(|why| format!("{why}{}", last_said(&log_path)))?;
        let hello = wire::parse_hello(&hello)
            .map_err(|why| format!("the provider `{name}` broke the protocol: {why}"))?;
        if hello.provider != name {
            return Err(format!(
                "the provider `{name}` announced itself as {:?}",
                hello.provider
            ));
        }
        running.ops = hello.ops;
        Ok(running)
    }

    fn call_provider(&mut self, call: Call<'_>) -> Outcome {
        let Some(decl) = self.manifest.get(call.provider).cloned() else {
            return Outcome::Unreachable(format!(
                "the provider `{}` is in no manifest the run accepted",
                call.provider
            ));
        };
        // A manifest that declares its ops refuses an unknown one
        // without a process: the op set is known before the lease.
        if let Some(ops) = &decl.ops
            && !ops.iter().any(|op| op == call.op)
        {
            return Outcome::OpUnknown {
                op: call.op.to_owned(),
                ops: ops.clone(),
            };
        }
        let timeout_ms = decl
            .timeout_ms
            .unwrap_or(call.timeout_ms)
            .min(call.timeout_ms);
        if !self.running.contains_key(call.provider) {
            match self.start(call.provider) {
                Ok(running) => {
                    self.running.insert(call.provider.to_owned(), running);
                }
                Err(why) => return Outcome::Unreachable(why),
            }
        }
        let Some(running) = self.running.get(call.provider) else {
            return Outcome::Unreachable("the provider's process never started".to_owned());
        };
        if !running.ops.iter().any(|op| op == call.op) {
            return Outcome::OpUnknown {
                op: call.op.to_owned(),
                ops: running.ops.clone(),
            };
        }
        self.next += 1;
        let id = format!("p{}", self.next);
        let frame = wire::call_frame(&id, call.op, &call.input, timeout_ms, call.run, call.step);
        let Some(running) = self.running.get_mut(call.provider) else {
            return Outcome::Unreachable("the provider's process never started".to_owned());
        };
        let written = running.stdin.as_mut().map(|stdin| {
            stdin
                .write_all(frame.as_bytes())
                .and_then(|()| stdin.flush())
        });
        match written {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                self.stop(call.provider, true);
                return Outcome::Unreachable(format!(
                    "the provider `{}` took no call: {error}",
                    call.provider
                ));
            }
            None => {
                self.stop(call.provider, true);
                return Outcome::Unreachable(format!(
                    "the provider `{}`'s stdin is already closed",
                    call.provider
                ));
            }
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let answer = read_line(running, deadline);
        match answer {
            Ok(Some(line)) => match wire::parse_result(&line) {
                Ok(answer) if answer.id == id => {
                    let secret = decl.secret_ops.iter().any(|op| op == call.op) || answer.secret;
                    if answer.ok {
                        Outcome::Value(answer.value.unwrap_or(serde_json::Value::Null), secret)
                    } else {
                        let (code, message) = answer.error.unwrap_or_default();
                        Outcome::Failed { code, message }
                    }
                }
                Ok(answer) => {
                    self.stop(call.provider, true);
                    Outcome::Unreachable(format!(
                        "the provider `{}` answered call {} under the id {}",
                        call.provider, id, answer.id
                    ))
                }
                Err(why) => {
                    self.stop(call.provider, true);
                    Outcome::Unreachable(format!(
                        "the provider `{}` broke the protocol: {why}",
                        call.provider
                    ))
                }
            },
            // The deadline passed: the process is killed (the ladder
            // inside stop) and the next call restarts it lazily.
            Ok(None) => {
                self.stop(call.provider, true);
                Outcome::Timeout(format!(
                    "the provider `{}` answered no `{}` within {timeout_ms} ms",
                    call.provider, call.op
                ))
            }
            Err(why) => {
                self.stop(call.provider, true);
                Outcome::Unreachable(format!(
                    "the provider `{}` broke the protocol: {why}",
                    call.provider
                ))
            }
        }
    }
}

impl Host for Subprocess<'_> {
    fn call(&mut self, call: Call<'_>) -> Outcome {
        self.call_provider(call)
    }

    fn via(&self, _provider: &str) -> &'static str {
        "subprocess"
    }
}

impl Drop for Subprocess<'_> {
    /// The backstop when the caller never finished: nothing outlives
    /// the run that started it.
    fn drop(&mut self) {
        let names: Vec<String> = self.running.keys().cloned().collect();
        for name in names {
            self.stop(&name, false);
        }
    }
}

/// One environment value, the caller's own or the fallback named.
fn base_env(name: &str, fallback: &str) -> std::ffi::OsString {
    std::env::var_os(name).unwrap_or_else(|| std::ffi::OsString::from(fallback))
}

/// What a provider that never answered wrote last on its stderr, and where.
fn last_said(log: &std::path::Path) -> String {
    let said = fs::read(log).unwrap_or_default();
    let said = String::from_utf8_lossy(&said);
    let last = said.lines().rfind(|line| !line.trim().is_empty());
    last.map_or_else(String::new, |line| {
        let line: String = line.trim().chars().take(300).collect();
        format!("; it wrote: {line} (all of it in {})", log.display())
    })
}

/// One line off the provider's stdout, bounded by `deadline`. `Ok(None)`
/// is the deadline; `Err` is a protocol break — a closed stream, a
/// line past the cap, a failed poll.
fn read_line(running: &mut Running, deadline: Instant) -> Result<Option<String>, String> {
    loop {
        if let Some(at) = running.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = running.buffer.drain(..=at).collect();
            let line = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
            return Ok(Some(line.trim_end_matches('\r').to_owned()));
        }
        if running.buffer.len() > LINE_CAP {
            return Err("a line past the 16 MiB cap".to_owned());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        let mut poll = libc::pollfd {
            fd: running.stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a one-element array and a bounded timeout.
        let ready = unsafe {
            libc::poll(
                &mut poll,
                1,
                remaining.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("waiting on the provider: {error}"));
        }
        if ready == 0 {
            return Ok(None);
        }
        let mut chunk = [0_u8; 8192];
        let read = running.stdout.read(&mut chunk);
        match read {
            Ok(0) => return Err("the provider closed its stdout mid-call".to_owned()),
            Ok(count) => running.buffer.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("reading the provider: {error}")),
        }
    }
}

/// Scrub one log in place: every line through the caller's scrubber,
/// written back only when it changed.
fn scrub(path: &std::path::Path, redact: &dyn Fn(&mut String)) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    let Ok(mut text) = String::from_utf8(bytes) else {
        // Bytes no scrubber can reason about never stay: the log is
        // truncated rather than leaking raw provider output.
        let _ = fs::write(path, b"");
        return;
    };
    let before = text.clone();
    redact(&mut text);
    if text != before {
        let _ = fs::write(path, text.as_bytes());
    }
}
