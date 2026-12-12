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
/// what the child left. `state` is the case's state directory, whose
/// `webprobe/runs` holds the run trees a `run-file` hold looks into.
pub(crate) fn run(
    mut command: Command,
    case: &Case,
    stdin: &[u8],
    state: &Path,
) -> Result<Output, String> {
    let signal = match case.option("signal") {
        Some("INT") => libc::SIGINT,
        Some("TERM") => libc::SIGTERM,
        other => return Err(format!("signal={other:?} is not INT or TERM")),
    };
    let at = case.option("at").unwrap_or("");
    let after = case.option("after");
    if after.is_some() && !matches!(at, "stdout" | "stderr") {
        return Err("after= needs at=stdout or at=stderr".to_owned());
    }
    if at == "run-file" && run_file_size(case)?.is_none() {
        return Err("at=run-file needs run-file-size=REL~BYTES".to_owned());
    }
    let held = match at {
        "stdout" | "stderr" if after.is_some() => Some(sized_pipe()?),
        "stdout" | "stderr" => Some(full_pipe()?),
        "stdin" | "run-file" => None,
        other => {
            return Err(format!(
                "at={other:?} is not stdin, stdout, stderr or run-file"
            ));
        }
    };
    let program = std::path::PathBuf::from(command.get_program());
    command.stdin(Stdio::piped());
    let mut held_reader = None;
    let mut filler = None;
    match (at, held) {
        ("stdout", Some((reader, writer))) => {
            if after.is_some() {
                filler = Some(writer.try_clone().map_err(|e| format!("dup: {e}"))?);
            }
            command.stdout(Stdio::from(writer)).stderr(Stdio::piped());
            held_reader = Some(reader);
        }
        ("stderr", Some((reader, writer))) => {
            if after.is_some() {
                filler = Some(writer.try_clone().map_err(|e| format!("dup: {e}"))?);
            }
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
    // would unblock the child before the signal lands. With after=, it
    // is read up to the needle and then filled, so the child's next
    // write on it blocks.
    let mut drains = drain(&mut child);
    let mut prefix = None;
    let mut fill = None;

    let delivered = (|| -> Result<(), String> {
        if let Some(needle) = after {
            let reader = held_reader.take().ok_or("no held stream to read")?;
            let (reader, seen) = read_until(pid, reader, needle)?;
            let writer = filler.take().ok_or("no filler for the held pipe")?;
            fill = Some(fill_pipe(&reader, writer)?);
            held_reader = Some(reader);
            prefix = Some(seen);
        }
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
            // A run-tree file that has grown to the named size: the
            // point where a step stands mid-write.
            "run-file" => {
                let (rel, bytes) = run_file_size(case)?.ok_or("run-file-size is missing")?;
                wait_for(
                    pid,
                    &format!("a run tree file {rel} of {bytes} bytes"),
                    || run_file_grown(state, &rel, bytes),
                )
            }
            other => Err(format!("at={other:?} has no hold")),
        }?;
        send(pid, signal)?;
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
    let (mut stdout, mut stderr) = drains.join()?;
    if let Some(fill) = fill {
        fill.join()
            .map_err(|_| "the pipe filler panicked".to_owned())?;
    }
    // A stream held after a needle keeps only what preceded the hold.
    if let Some(seen) = prefix {
        if at == "stdout" {
            stdout = seen;
        } else {
            stderr = seen;
        }
    }
    Ok(Output {
        exit: status.code(),
        stdout,
        stderr,
    })
}

/// `run-file-size=REL~BYTES`: the run-tree file, and the size it must
/// have reached, of an `at=run-file` hold.
fn run_file_size(case: &Case) -> Result<Option<(String, u64)>, String> {
    match case.option("run-file-size") {
        None => Ok(None),
        Some(spec) => match spec.split_once('~') {
            Some((rel, bytes)) => bytes
                .parse::<u64>()
                .map(|bytes| Some((rel.to_owned(), bytes)))
                .map_err(|_| format!("run-file-size {spec:?} is not REL~BYTES")),
            None => Err(format!("run-file-size {spec:?} is not REL~BYTES")),
        },
    }
}

/// Whether some run directory under `state` holds `rel` with at least
/// `bytes` bytes.
fn run_file_grown(state: &Path, rel: &str, bytes: u64) -> Result<bool, String> {
    for entry in fs::read_dir(state.join("webprobe").join("runs"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
    {
        match fs::metadata(entry.path().join(rel)) {
            Ok(held) if held.len() >= bytes => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", entry.path().join(rel).display())),
        }
    }
    Ok(false)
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

/// A pipe sized to [`HELD_PIPE`] and empty, as (reader, writer).
fn sized_pipe() -> Result<(File, OwnedFd), String> {
    let (reader, writer) = pipe()?;
    // SAFETY: a valid descriptor and an integer argument.
    if unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, HELD_PIPE as i32) } < 0 {
        return Err(format!("F_SETPIPE_SZ: {}", std::io::Error::last_os_error()));
    }
    Ok((reader, writer))
}

/// Read the held stream on a thread until `needle` has appeared, and
/// hand back the reader with everything read.
fn read_until(pid: libc::pid_t, reader: File, needle: &str) -> Result<(File, Vec<u8>), String> {
    let wanted = needle.as_bytes().to_vec();
    let handle = thread::spawn(move || {
        let mut reader = reader;
        let mut seen = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            if seen.windows(wanted.len()).any(|w| w == wanted.as_slice()) {
                return (reader, seen, true);
            }
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => return (reader, seen, false),
                Ok(n) => seen.extend_from_slice(&chunk[..n]),
            }
        }
    });
    let start = Instant::now();
    while !handle.is_finished() {
        if start.elapsed() > HOLD_LIMIT {
            return Err(format!("no {needle:?} within {}s", HOLD_LIMIT.as_secs()));
        }
        thread::sleep(Duration::from_millis(1));
    }
    let (reader, seen, found) = handle
        .join()
        .map_err(|_| "the needle reader panicked".to_owned())?;
    if !found {
        let _ = pid;
        return Err(format!("the held stream ended before {needle:?}"));
    }
    Ok((reader, seen))
}

/// Fill the held pipe to capacity from the harness's own copy of its
/// writing end, on a thread: a racing write by the child can then only
/// delay the filler, never the harness.
fn fill_pipe(reader: &File, writer: OwnedFd) -> Result<JoinHandle<()>, String> {
    let mut queued: libc::c_int = 0;
    // SAFETY: a valid descriptor and a pointer to an int.
    if unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &mut queued) } != 0 {
        return Err(format!("FIONREAD: {}", std::io::Error::last_os_error()));
    }
    let room = HELD_PIPE.saturating_sub(usize::try_from(queued).unwrap_or(HELD_PIPE));
    Ok(thread::spawn(move || {
        let mut writer = File::from(writer);
        let _ = writer.write_all(&vec![b'.'; room]);
    }))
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
/// a system call on descriptor `fd`. Linux 6.14 renamed the pipe
/// functions to `anon_pipe_read` and `anon_pipe_write`, so the name is
/// matched with or without that prefix.
fn blocked_on(pid: libc::pid_t, function: &str, fd: u64) -> Result<bool, String> {
    let waiting = fs::read_to_string(format!("/proc/{pid}/wchan"))
        .is_ok_and(|w| w == function || w.strip_prefix("anon_") == Some(function));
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
