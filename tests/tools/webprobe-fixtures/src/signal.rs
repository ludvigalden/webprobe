//! Signal cases: the child is held at an observed point, never a timed
//! one, then sent SIGINT or SIGTERM. The hold points are listed in the
//! fixture README.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::manifest::Case;
use crate::run::Output;

/// How long a hold point may take to appear. Only a broken binary or
/// harness reaches it; the case then fails, never passes.
const HOLD_LIMIT: Duration = Duration::from_secs(60);

/// The size the held pipe is set to and filled with.
const HELD_PIPE: usize = 4096;

/// Run `command` to the case's hold point, send its signal, and collect
/// what the child left.
pub(crate) fn run(
    mut command: Command,
    case: &Case,
    stdin: &[u8],
    root: &Path,
) -> Result<Output, String> {
    let signal = match case.option("signal") {
        Some("INT") => libc::SIGINT,
        Some("TERM") => libc::SIGTERM,
        other => return Err(format!("signal={other:?} is not INT or TERM")),
    };
    let at = case.option("at").unwrap_or("");
    let held = match at {
        "stdout" | "stderr" => Some(full_pipe()?),
        "stdin" | "read-copy" => None,
        other => {
            return Err(format!(
                "at={other:?} is not stdin, read-copy, stdout or stderr"
            ));
        }
    };
    let program = std::path::PathBuf::from(command.get_program());
    command.stdin(Stdio::piped());
    let mut held_reader = None;
    match (at, held) {
        ("stdout", Some((reader, writer))) => {
            command.stdout(Stdio::from(writer)).stderr(Stdio::piped());
            held_reader = Some(reader);
        }
        ("stderr", Some((reader, writer))) => {
            command.stdout(Stdio::piped()).stderr(Stdio::from(writer));
            held_reader = Some(reader);
        }
        _ => {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
    }
    match case.option("closed") {
        None => {}
        Some("stdout") if at != "stdout" => {
            command.stdout(Stdio::from(closed_pipe()?));
        }
        Some(other) => return Err(format!("closed={other} is not stdout, or stdout is held")),
    }
    let mut child = command.spawn().map_err(|error| format!("spawn: {error}"))?;
    // The parent's copy of the held writer must close, or the drain
    // below never sees the end of the stream.
    drop(command);
    let pid = child.id() as libc::pid_t;

    let mut pipe = child.stdin.take().ok_or("child stdin is not piped")?;
    pipe.write_all(stdin)
        .map_err(|error| format!("feed stdin: {error}"))?;
    let kept_open = if at == "stdin" {
        Some(pipe)
    } else {
        drop(pipe);
        None
    };
    // The held stream is read only after the signal: reading it earlier
    // would unblock the child before the signal lands.
    let mut drains = drain(&mut child);

    let delivered = (|| -> Result<(), String> {
        wait_for(pid, "the signal mask", || masked(pid, &program))?;
        match at {
            "stdin" => wait_for(pid, "a blocked stdin read", || {
                blocked_on(pid, "pipe_read", 0)
            }),
            "stdout" => wait_for(pid, "a blocked stdout write", || {
                blocked_on(pid, "pipe_write", 1)
            }),
            "stderr" => wait_for(pid, "a blocked stderr write", || {
                blocked_on(pid, "pipe_write", 2)
            }),
            _ => hold_on_read_copy(pid, root),
        }?;
        send(pid, signal)?;
        if at == "read-copy" {
            send(pid, libc::SIGCONT)?;
        }
        Ok(())
    })();
    if let Err(why) = delivered {
        let _ = child.kill();
        let _ = child.wait();
        return Err(why);
    }
    // The held stream stays full until the child is gone, so the signal
    // is the only thing that can end it.
    let status = exited(&mut child)?;
    if let Some(held) = held_reader {
        drains.held(held, at == "stdout");
    }
    drop(kept_open);
    let (stdout, stderr) = drains.join()?;
    Ok(Output {
        exit: status.code(),
        stdout,
        stderr,
    })
}

/// The writing end of a pipe whose reader is closed.
fn closed_pipe() -> Result<OwnedFd, String> {
    let (reader, writer) = pipe()?;
    drop(reader);
    Ok(writer)
}

fn pipe() -> Result<(File, OwnedFd), String> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for both descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: pipe2 returned two fresh descriptors this function owns.
    Ok(unsafe { (File::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Wait for the child to exit after its signal; one still running at
/// the hold limit is killed and the case fails.
fn exited(child: &mut Child) -> Result<std::process::ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if start.elapsed() > HOLD_LIMIT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the child ignored its signal for {}s",
                    HOLD_LIMIT.as_secs()
                ));
            }
            Ok(None) => thread::yield_now(),
            Err(error) => return Err(format!("wait for the child: {error}")),
        }
    }
}

/// A pipe sized to [`HELD_PIPE`] and already full, as (reader, writer).
fn full_pipe() -> Result<(File, OwnedFd), String> {
    let (reader, writer) = pipe()?;
    // SAFETY: a valid descriptor and an integer argument.
    let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, HELD_PIPE as i32) };
    if size < 0 {
        return Err(format!("F_SETPIPE_SZ: {}", std::io::Error::last_os_error()));
    }
    let mut writer = File::from(writer);
    writer
        .write_all(&vec![b'.'; size as usize])
        .map_err(|error| format!("fill the held pipe: {error}"))?;
    Ok((reader, OwnedFd::from(writer)))
}

/// Streams read to their end on their own threads, so a chatty child
/// never stalls on them. A held stream's filler is dropped.
struct Drains {
    stdout: Option<JoinHandle<Vec<u8>>>,
    stderr: Option<JoinHandle<Vec<u8>>>,
}

impl Drains {
    fn held(&mut self, file: File, is_stdout: bool) {
        let handle = reader(Box::new(file), HELD_PIPE);
        if is_stdout {
            self.stdout = Some(handle);
        } else {
            self.stderr = Some(handle);
        }
    }

    fn join(self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let take = |handle: Option<JoinHandle<Vec<u8>>>, name: &str| match handle {
            Some(handle) => handle
                .join()
                .map_err(|_| format!("the {name} drain panicked")),
            None => Ok(Vec::new()),
        };
        Ok((take(self.stdout, "stdout")?, take(self.stderr, "stderr")?))
    }
}

fn reader(mut source: Box<dyn Read + Send>, filler: usize) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = source.read_to_end(&mut bytes);
        bytes.split_off(filler.min(bytes.len()))
    })
}

fn drain(child: &mut Child) -> Drains {
    Drains {
        stdout: child.stdout.take().map(|pipe| reader(Box::new(pipe), 0)),
        stderr: child.stderr.take().map(|pipe| reader(Box::new(pipe), 0)),
    }
}

/// Poll the child's state until `ready`, failing if it exits first or
/// the hold never appears.
fn wait_for(
    pid: libc::pid_t,
    what: &str,
    mut ready: impl FnMut() -> Result<bool, String>,
) -> Result<(), String> {
    let start = Instant::now();
    loop {
        if ready()? {
            return Ok(());
        }
        if !alive(pid) {
            return Err(format!("the child ended before {what}"));
        }
        if start.elapsed() > HOLD_LIMIT {
            return Err(format!("no {what} within {}s", HOLD_LIMIT.as_secs()));
        }
        thread::yield_now();
    }
}

/// The child runs the binary with SIGINT and SIGTERM blocked, so the
/// default action cannot answer. The image is checked first: a child
/// blocks every signal until it execs.
fn masked(pid: libc::pid_t, program: &Path) -> Result<bool, String> {
    if fs::read_link(format!("/proc/{pid}/exe")).ok().as_deref() != Some(program) {
        return Ok(false);
    }
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return Ok(false);
    };
    let blocked = status
        .lines()
        .find_map(|line| line.strip_prefix("SigBlk:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .unwrap_or(0);
    let wanted = (1u64 << (libc::SIGINT - 1)) | (1u64 << (libc::SIGTERM - 1));
    Ok(blocked & wanted == wanted)
}

/// The child's main thread sleeps in the named kernel function inside
/// a system call on descriptor `fd`.
fn blocked_on(pid: libc::pid_t, function: &str, fd: u64) -> Result<bool, String> {
    let waiting = fs::read_to_string(format!("/proc/{pid}/wchan")).is_ok_and(|w| w == function);
    // `/proc/<pid>/syscall` is the call number, then its arguments in
    // hex; the first argument of read and write is the descriptor.
    let on_fd = fs::read_to_string(format!("/proc/{pid}/syscall")).is_ok_and(|call| {
        call.split_whitespace()
            .nth(1)
            .and_then(|arg| u64::from_str_radix(arg.trim_start_matches("0x"), 16).ok())
            == Some(fd)
    });
    Ok(waiting && on_fd)
}

fn alive(pid: libc::pid_t) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        !stat
            .rsplit(')')
            .next()
            .unwrap_or("")
            .trim_start()
            .starts_with('Z')
    })
}

/// Stop the child once its read copy exists in `root`, and confirm the
/// copy is still there while it is stopped.
fn hold_on_read_copy(pid: libc::pid_t, root: &Path) -> Result<(), String> {
    wait_for(pid, "the read copy", || Ok(read_copy(root)))?;
    send(pid, libc::SIGSTOP)?;
    wait_for(pid, "the stopped state", || Ok(stopped(pid)))?;
    if read_copy(root) {
        Ok(())
    } else {
        let _ = send(pid, libc::SIGCONT);
        Err("the read copy was gone before the child stopped; the hold missed".to_owned())
    }
}

fn read_copy(root: &Path) -> bool {
    fs::read_dir(root).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".webprobe-input-")
        })
    })
}

fn stopped(pid: libc::pid_t) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit(')')
            .next()
            .unwrap_or("")
            .trim_start()
            .starts_with('T')
    })
}

fn send(pid: libc::pid_t, signal: libc::c_int) -> Result<(), String> {
    // SAFETY: kill only reads its arguments.
    if unsafe { libc::kill(pid, signal) } == 0 {
        Ok(())
    } else {
        Err(format!(
            "kill {pid} {signal}: {}",
            std::io::Error::last_os_error()
        ))
    }
}
