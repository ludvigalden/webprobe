//! Resolving one secret reference through a program the host starts:
//! the `op` CLI for an `op://…` reference, a command source the
//! manifest declares for a `<source>:<key>` one. The value travels in
//! the answer alone — never in a message, a record or a log — and a
//! source that cannot resolve the reference fails naming it, not a value.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use webprobe_lease::{Program, Stream};

use crate::subprocess::Launcher;

/// The program the built-in 1Password source runs, by bare name.
pub const OP_PROGRAM: &str = "op";

/// What the built-in 1Password source receives of webprobe's
/// environment beyond the `PATH`/`HOME`/`LANG` base: a service-account
/// token, when the host holds one.
pub const OP_ENV_PASS: [&str; 1] = ["OP_SERVICE_ACCOUNT_TOKEN"];

/// How long a signalled source may take to die before it is killed, and
/// so the most a step can run past its bound: everything the source
/// started has left the pipe, or been killed, by then.
pub const KILL_GRACE: Duration = Duration::from_secs(2);

/// How often the source is asked whether it has ended.
const POLL: Duration = Duration::from_millis(25);

/// How one reference's resolution ended.
#[derive(Debug)]
pub enum Outcome {
    /// The source's answer, validated: one clean line.
    Value(String),
    /// The source ran and did not answer: it exited with a status other
    /// than zero, whatever it printed, or exited zero having printed
    /// nothing. An execution error.
    Refused { exit: Option<i32> },
    /// The source exited zero and printed something that is not a
    /// secret: why, never what. Deterministic, so never retryable.
    Malformed(&'static str),
    /// The source's program could not be started. An infrastructure
    /// failure.
    Unreachable(String),
    /// The source outlived its bound, itself or through a process it
    /// left holding its output. An infrastructure failure.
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

/// The most bytes a secret may hold: a value of exactly this many is
/// one, a byte more is not. The same ceiling for every source.
pub const VALUE_MAX_BYTES: usize = 64 * 1024;

/// Whether an answer is one secret: exactly one line, not empty, no
/// control character, no leading or trailing whitespace. The line's own
/// ending is the one thing removed before this judges: a single `\n` or
/// `\r\n` at the very end. Nothing else is trimmed — a value that
/// carries anything more is refused, not cleaned into a secret.
pub fn validate(answer: &str) -> Result<(), &'static str> {
    if answer.is_empty() {
        return Err("nothing");
    }
    if answer.contains(['\n', '\r']) {
        return Err("more than one line");
    }
    if answer.chars().any(char::is_control) {
        return Err("a control character");
    }
    if answer.trim() != answer {
        return Err("leading or trailing whitespace");
    }
    Ok(())
}

/// The answer with its one line ending removed, as [`validate`] takes
/// it: `\r\n` or `\n` at the very end, and nothing else.
fn without_line_ending(answer: &str) -> &str {
    answer
        .strip_suffix("\r\n")
        .or_else(|| answer.strip_suffix('\n'))
        .unwrap_or(answer)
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
        .stderr(Stream::Null)
        // The source leads a group of its own: whatever it starts can be
        // ended as one when the bound passes.
        .own_process_group()
        // webprobe blocks SIGINT and SIGTERM in every thread and the mask
        // survives exec: cleared, so the bound's first phase can land.
        .unblock_signals();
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
/// every other child, leading a process group of its own. `bound`
/// covers the whole resolution: the source's run, and the reading of
/// its output afterwards — a process the source left holding the pipe
/// cannot hold the step, since at the bound the whole group is told to
/// end and, after [`KILL_GRACE`], killed. The exit status is read
/// whatever the output holds: a source that exits with anything but
/// zero has refused, and nothing it printed is an answer.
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
    // Its own group: the child's id is the group's.
    let group = child.id() as i32;
    let mut stdout = child.stdout.take();
    let cap = request.cap;
    // The output is drained in a thread of its own, so a source never
    // blocks on a full pipe, and reported through a channel, so a holder
    // of the pipe can keep the thread from finishing, never the step.
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        // Three bytes past the cap: the longest line ending and one
        // more, so a value over the ceiling is told from one at it.
        let _ = sent.send(drain(stdout.as_mut(), cap + 3));
    });
    let until = Instant::now() + bound;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status.code()),
            Ok(None) => {}
            Err(why) => {
                end_group(group, &mut child);
                return Outcome::Unreachable(format!(
                    "the source's program could not be waited on: {why}"
                ));
            }
        }
        if Instant::now() >= until {
            break None;
        }
        std::thread::sleep(POLL);
    };
    let Some(code) = status else {
        // The source itself outlived the bound.
        end_group(group, &mut child);
        return Outcome::Timeout;
    };
    // The source ended; what it left holding the pipe has whatever
    // remains of the bound to let the output go.
    let left = until.saturating_duration_since(Instant::now());
    let answer = match received.recv_timeout(left) {
        Ok(answer) => answer,
        Err(_) => {
            end_group(group, &mut child);
            return Outcome::Timeout;
        }
    };
    if code != Some(0) {
        return Outcome::Refused { exit: code };
    }
    let Ok(answer) = String::from_utf8(answer) else {
        return Outcome::Malformed("bytes that are not UTF-8");
    };
    let answer = without_line_ending(&answer);
    if answer.len() > cap {
        return Outcome::Malformed("more bytes than a secret may hold");
    }
    if let Err(why) = validate(answer) {
        return match why {
            "nothing" => Outcome::Refused { exit: code },
            _ => Outcome::Malformed(why),
        };
    }
    Outcome::Value(answer.to_owned())
}

/// End the source's whole group once the bound has passed: told to end,
/// then — once the child itself is gone, or after [`KILL_GRACE`] if it
/// is not — killed, whatever it left included. The child is reaped.
fn end_group(group: i32, child: &mut std::process::Child) {
    // SAFETY: a plain group id, negated to reach the whole group.
    unsafe { libc::kill(-group, libc::SIGTERM) };
    let grace = Instant::now() + KILL_GRACE;
    while Instant::now() < grace && !child.try_wait().is_ok_and(|waited| waited.is_some()) {
        std::thread::sleep(POLL);
    }
    // SAFETY: as above.
    unsafe { libc::kill(-group, libc::SIGKILL) };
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
