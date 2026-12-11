//! Resolving one secret reference through a program the host starts:
//! the `op` CLI for an `op://…` reference, a command source the
//! manifest declares for a `<source>:<key>` one. The value travels in
//! the answer alone — never in a message, a record or a log — and a
//! source that cannot resolve the reference fails naming it, not a value.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use webprobe_lease::{Program, Stream};

use crate::subprocess::Launcher;

/// The program the built-in 1Password source runs, by bare name.
pub const OP_PROGRAM: &str = "op";

/// What the built-in 1Password source receives of webprobe's
/// environment beyond the `PATH`/`HOME`/`LANG` base: a service-account
/// token, when the host holds one.
pub const OP_ENV_PASS: [&str; 1] = ["OP_SERVICE_ACCOUNT_TOKEN"];

/// How long a killed source may take to die once told to.
const KILL_GRACE: Duration = Duration::from_secs(2);

/// How one reference's resolution ended.
#[derive(Debug)]
pub enum Outcome {
    /// The source's answer, its trailing line ending removed.
    Value(String),
    /// The source ran and refused to answer: `op` with no signed-in
    /// session or no such item, a command source with no such key. An
    /// execution error.
    Refused { exit: Option<i32> },
    /// The source's program could not be started or answered nothing a
    /// secret may be. An infrastructure failure.
    Unreachable(String),
    /// The source outlived its bound. An infrastructure failure.
    Timeout,
}

/// One program to run for one reference.
pub struct Request<'a> {
    /// The program, already resolved to one file.
    pub program: &'a Path,
    /// The whole command after the program; the reference it serves is
    /// the only thing besides a flag that belongs here.
    pub args: Vec<String>,
    /// The environment variables the program receives beyond the
    /// `PATH`/`HOME`/`LANG` base.
    pub env_pass: &'a [String],
    /// The most bytes the answer may hold; past it the source is
    /// broken, not read partially.
    pub cap: usize,
}

/// Where the 1Password CLI is found: the first `PATH` entry holding an
/// executable of its name. `None` names the absence the failure
/// carries, never a silent skip.
pub fn op_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(OP_PROGRAM);
        if candidate.is_file() {
            use std::os::unix::fs::PermissionsExt;
            let executable = std::fs::metadata(&candidate)
                .map(|meta| meta.permissions().mode() & 0o111 != 0)
                .unwrap_or(false);
            if executable {
                return Some(candidate);
            }
        }
    }
    None
}

/// The base environment every source receives, cleared of everything
/// else: a source cannot reach webprobe's own credentials, and nothing
/// of the run's reaches it either.
fn base_program(request: &Request<'_>) -> Program {
    let mut program = Program::new(request.program)
        .env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
        )
        .stdin(Stream::Null)
        .stdout(Stream::Piped)
        // A source's standard error is never kept and never shown: what
        // it says, about the vault or about the value, is not for any
        // record to hold.
        .stderr(Stream::Null);
    if let Some(home) = std::env::var_os("HOME") {
        program = program.env("HOME", home);
    }
    if let Some(lang) = std::env::var_os("LANG") {
        program = program.env("LANG", lang);
    }
    for passed in request.env_pass {
        if let Some(value) = std::env::var_os(passed) {
            program = program.env(passed, value);
        }
    }
    for arg in &request.args {
        program = program.arg(arg.clone());
    }
    program
}

/// Run one source and read its answer. The child starts under the
/// run's grant through the caller's launcher, like the browser and
/// every other child; a run past its bound is killed through the same
/// ladder a provider's child is.
pub fn answer(launcher: &dyn Launcher, request: Request<'_>, bound: Duration) -> Outcome {
    let program = base_program(&request);
    let mut child = match launcher.launch(program) {
        Ok(child) => child,
        Err(why) => {
            return Outcome::Unreachable(format!(
                "the source's program {} never started: {why}",
                request.program.display()
            ));
        }
    };
    let mut stdout = child.stdout.take();
    let cap = request.cap;
    let reader = std::thread::spawn(move || drain(stdout.as_mut(), cap));
    let until = Instant::now() + bound;
    let status = loop {
        match child.try_wait() {
            // `None` here is a status with no code (a signal ended the
            // source), not a source still running.
            Ok(Some(status)) => break Some(status.code()),
            Ok(None) => {}
            Err(why) => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::Unreachable(format!(
                    "the source's program could not be waited on: {why}"
                ));
            }
        }
        if Instant::now() >= until {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let Some(code) = status else {
        kill(&mut child);
        let _ = reader.join();
        return Outcome::Timeout;
    };
    let Ok(answer) = reader.join() else {
        return Outcome::Unreachable("the source's answer was lost while it was read".to_owned());
    };
    if answer.len() > cap {
        return Outcome::Unreachable(format!(
            "the source answered past its {cap}-byte bound, so it is not answering a secret"
        ));
    }
    let Ok(answer) = String::from_utf8(answer) else {
        return Outcome::Unreachable(
            "the source answered bytes that are not UTF-8, which no header or cookie can \
             carry"
                .to_owned(),
        );
    };
    let answer = answer.trim_end_matches(['\n', '\r']);
    if answer.is_empty() {
        Outcome::Refused { exit: code }
    } else {
        Outcome::Value(answer.to_owned())
    }
}

/// The kill ladder once a source outlived its bound: told to end, a
/// grace for an orderly exit, then SIGKILL.
fn kill(child: &mut std::process::Child) {
    // SAFETY: a plain signal number.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let grace = Instant::now() + KILL_GRACE;
    while Instant::now() < grace {
        if child.try_wait().is_ok_and(|waited| waited.is_some()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// One stream drained to its end, keeping at most one byte past the cap
/// so the bound is detectable while the source never blocks on a full
/// pipe: whatever the cap rejects is read and dropped.
fn drain<R: Read>(stream: Option<&mut R>, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut sink = [0u8; 8192];
    let Some(stream) = stream else {
        return kept;
    };
    loop {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => return kept,
            Ok(read) => {
                if kept.len() < cap + 1 {
                    let room = cap + 1 - kept.len();
                    kept.extend_from_slice(&sink[..read.min(room)]);
                }
            }
        }
    }
}
