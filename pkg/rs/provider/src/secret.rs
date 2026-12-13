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

use crate::orphans::{self, Left, Watch};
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
    /// nothing. An execution error. `cut` says that what it had printed
    /// is not known to be its whole output: a process it left still held
    /// the output when the step ended that process — with exit zero, that
    /// is the refusal's reason.
    Refused { exit: Option<i32>, cut: bool },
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

/// One reference's resolution: how it ended, and what the step did about
/// what its source left behind.
#[derive(Debug)]
pub struct Answer {
    pub outcome: Outcome,
    pub left: Left,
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
        // ended as one when the bound passes. Every child starts with the
        // default signal mask, the launch's own doing.
        .own_process_group();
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

/// The inode of the pipe a stream reads, as `/proc` names it in the
/// descriptor table of a process holding it; `None` where it cannot be
/// read, and then every process the step ends is taken to hold the
/// output.
fn pipe_of(stream: &std::process::ChildStdout) -> Option<u64> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let held = std::fs::metadata(format!("/proc/self/fd/{}", stream.as_raw_fd())).ok()?;
    Some(held.ino())
}

/// Whether what a source printed can be its whole answer. A line is
/// ended by its own ending or by the end of the output. The step's end
/// is neither: when the step itself ended a process that still held the
/// output, what had been printed by then may be all the answer or the
/// front of more, and nothing tells the two apart. So the answer is not
/// whole whatever its last line looks like: between binding a value that
/// may be cut and refusing one that may be whole, the step refuses. It is
/// judged from the bytes that exist when the source exits, never by
/// guessing what a child was going to print.
fn whole(left: &Left) -> bool {
    left.holders == 0
}

/// Run one source and read its answer. The child starts under the
/// run's grant through the caller's launcher, like the browser and
/// every other child, leading a process group of its own. `bound`
/// covers the whole resolution: the source's run, and the reading of
/// its output afterwards. The step's end is its own: whether the source
/// answered or outlived its bound, what it left behind — the rest of
/// its group, and any process it put in a session of its own — is ended
/// before this returns, and [`Answer::left`] says how that went. So a
/// process holding the pipe holds nothing: it is ended with the rest.
/// What it still had to print is lost with it, and nothing is guessed
/// about that: an answer is bound only when the step ended no process
/// still holding the output ([`whole`]), and one it cut is refused.
/// The exit status is read whatever the output holds: a source that
/// exits with anything but zero has refused, and nothing it printed is
/// an answer.
pub fn answer(launcher: &dyn Launcher, request: Request<'_>, bound: Duration) -> Answer {
    // Opened before the source starts, so what the source's tree leaves
    // can be told from anything else that is this process's child.
    let watch = Watch::open();
    let program = base_program(&request);
    let mut child = match launcher.launch(program) {
        Ok(child) => child,
        Err(why) => {
            return Answer {
                outcome: Outcome::Unreachable(format!(
                    "the source's program {} never started: {why}",
                    request.program.display()
                )),
                left: Left::NONE,
            };
        }
    };
    // Its own group: the child's id is the group's.
    let group = child.id() as i32;
    let mut stdout = child.stdout.take();
    // The pipe every process the source leaves may still hold open.
    let output = stdout.as_ref().and_then(pipe_of);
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
                let left = end(&watch, group, Some(&mut child), KILL_GRACE, output);
                return Answer {
                    outcome: Outcome::Unreachable(format!(
                        "the source's program could not be waited on: {why}"
                    )),
                    left,
                };
            }
        }
        if Instant::now() >= until {
            break None;
        }
        std::thread::sleep(POLL);
    };
    let Some(code) = status else {
        // The source itself outlived the bound: told to end with its
        // group, and killed after the grace if it does not.
        let left = end(&watch, group, Some(&mut child), KILL_GRACE, output);
        return Answer {
            outcome: Outcome::Timeout,
            left,
        };
    };
    // The source ended. What it left is ended now, so the pipe closes
    // and the step ends with the source's own run, not at its bound; a
    // process that would not die holds the pipe until the bound, and
    // is counted.
    let left = end(&watch, group, None, orphans::RETIRE_GRACE, output);
    let remaining = until.saturating_duration_since(Instant::now());
    let answer = match received.recv_timeout(remaining) {
        Ok(answer) => answer,
        Err(_) => {
            return Answer {
                outcome: Outcome::Timeout,
                left,
            };
        }
    };
    // What a source that did not exit zero printed is its error, never
    // its answer, whole or cut; a cut one is said to be. One that exited
    // zero with a process it left still holding the output has not
    // answered, whatever was printed.
    let cut = !whole(&left);
    if code != Some(0) || cut {
        return Answer {
            outcome: Outcome::Refused { exit: code, cut },
            left,
        };
    }
    let Ok(answer) = String::from_utf8(answer) else {
        return Answer {
            outcome: Outcome::Malformed("bytes that are not UTF-8"),
            left,
        };
    };
    let answer = without_line_ending(&answer);
    if answer.len() > cap {
        return Answer {
            outcome: Outcome::Malformed("more bytes than a secret may hold"),
            left,
        };
    }
    if let Err(why) = validate(answer) {
        return Answer {
            outcome: match why {
                "nothing" => Outcome::Refused {
                    exit: code,
                    cut: false,
                },
                _ => Outcome::Malformed(why),
            },
            left,
        };
    }
    Answer {
        outcome: Outcome::Value(answer.to_owned()),
        left,
    }
}

/// End the step's source and what it left. A source still running is
/// told to end with its group, given `grace`, killed and reaped. What
/// then remains of the group, and what the source's tree orphaned, the
/// watch ends, naming the output's pipe so a holder of it is known.
fn end(
    watch: &Watch,
    group: i32,
    child: Option<&mut std::process::Child>,
    grace: Duration,
    output: Option<u64>,
) -> Left {
    if let Some(child) = child {
        // SAFETY: a plain group id, negated to reach the whole group.
        unsafe { libc::kill(-group, libc::SIGTERM) };
        let until = Instant::now() + grace;
        while Instant::now() < until && !child.try_wait().is_ok_and(|waited| waited.is_some()) {
            std::thread::sleep(POLL);
        }
        // SAFETY: as above.
        unsafe { libc::kill(-group, libc::SIGKILL) };
        let _ = child.kill();
        let _ = child.wait();
    }
    watch.retire(group, orphans::RETIRE_GRACE, output)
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
