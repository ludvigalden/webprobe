//! The two ways a process is started, and the only ones the product
//! has: under a grant, inside the grant's budget before the program
//! runs ([`launch`]), and before any grant exists, for a tool the binary
//! runs first ([`launch_tool`]). Browsers, providers and those tools
//! all come through here.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Child, Stdio};

use crate::Error;
use crate::grant::Grant;

/// What one child stream is connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stream {
    Null,
    Piped,
    Inherit,
}

impl Stream {
    fn stdio(self) -> Stdio {
        match self {
            Stream::Null => Stdio::null(),
            Stream::Piped => Stdio::piped(),
            Stream::Inherit => Stdio::inherit(),
        }
    }
}

/// A program to start under a grant: its path, arguments, environment,
/// streams, and the bind mounts its child needs. Callers describe the
/// child; only [`launch`] turns the description into a process, so no
/// other code builds one.
#[derive(Clone, Debug)]
pub struct Program {
    path: PathBuf,
    args: Vec<OsString>,
    /// `None` inherits the caller's environment.
    env: Option<Vec<(OsString, OsString)>>,
    /// Standard input, output and error, in descriptor order.
    streams: [Stream; 3],
    /// An open descriptor the child's stdout is dup2'd onto, between
    /// joining the scope and exec; the caller keeps the file open
    /// through [`launch`]. Overrides `streams[1]`.
    stdout_fd: Option<i32>,
    /// An open descriptor the child's stderr is dup2'd onto, between
    /// joining the scope and exec; the caller keeps the file open
    /// through [`launch`]. Overrides `streams[2]`.
    stderr_fd: Option<i32>,
    /// Bind mounts, source over target, applied inside a private mount
    /// namespace the child enters between fork and exec. Empty means no
    /// namespace.
    mounts: Vec<(PathBuf, PathBuf)>,
    /// Whether the child leads a process group of its own, so a caller
    /// can signal everything it started as one.
    own_group: bool,
}

impl Program {
    /// `path` with no arguments, the caller's environment, and every
    /// stream inherited.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            args: Vec::new(),
            env: None,
            streams: [Stream::Inherit; 3],
            stdout_fd: None,
            stderr_fd: None,
            mounts: Vec::new(),
            own_group: false,
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I: IntoIterator<Item = A>, A: Into<OsString>>(mut self, args: I) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Start from an empty environment; [`Program::env`] adds to it.
    pub fn env_clear(mut self) -> Self {
        self.env = Some(Vec::new());
        self
    }

    pub fn env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.env
            .get_or_insert_with(Vec::new)
            .push((key.into(), value.into()));
        self
    }

    pub fn stdin(mut self, stream: Stream) -> Self {
        self.streams[0] = stream;
        self
    }

    pub fn stdout(mut self, stream: Stream) -> Self {
        self.streams[1] = stream;
        self
    }

    pub fn stderr(mut self, stream: Stream) -> Self {
        self.streams[2] = stream;
        self
    }

    /// Send the child's standard output onto `file`'s descriptor, as
    /// [`Program::stderr_file`] does standard error: a file the child
    /// writes straight into, so no pipe can fill and stall it.
    pub fn stdout_file(mut self, file: &std::fs::File) -> Self {
        use std::os::fd::AsRawFd;
        self.stdout_fd = Some(file.as_raw_fd());
        self
    }

    /// Send the child's standard error onto `file`'s descriptor: the
    /// dup2 runs in the child after it joins the grant's scope, before
    /// its program starts. The caller keeps the file open through
    /// [`launch`]; the descriptor's close-on-exec flag is the caller's
    /// to set.
    pub fn stderr_file(mut self, file: &std::fs::File) -> Self {
        use std::os::fd::AsRawFd;
        self.stderr_fd = Some(file.as_raw_fd());
        self
    }

    /// Enter a private mount namespace in the child and bind each
    /// `source` over its `target` inside it: the mounts are visible to
    /// the child and its descendants only, and end with them. The
    /// child's namespace is created after it joins the grant's scope,
    /// so nothing it runs is ever outside the budget. Linux only; a
    /// program naming mounts on another platform refuses to start.
    pub fn mounts(mut self, pairs: Vec<(PathBuf, PathBuf)>) -> Self {
        self.mounts = pairs;
        self
    }

    /// Start the child leading a process group of its own: its process
    /// id is the group's, and whatever it starts stays in that group
    /// unless it detaches on purpose. A caller can then end the whole
    /// group with one signal.
    pub fn own_process_group(mut self) -> Self {
        self.own_group = true;
        self
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Empty the signal mask in the child before its program runs.
    /// webprobe blocks SIGINT and SIGTERM in every thread, and a blocked
    /// mask survives exec: every child is cleared, so a signal a caller
    /// or the lease sends it lands. Never an opt-in: a path that forgot
    /// to ask would hand its child the blocked mask unseen.
    fn default_signal_mask() -> std::io::Result<()> {
        // SAFETY: a signal-set call and a mask call on a zeroed set;
        // both are async-signal-safe and allocate nothing.
        unsafe {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut empty) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// A command for a tool webprobe runs before any grant exists to start
/// it under [`launch`]: the NSS tools that provision a client
/// certificate, and the request to relmap for a browser build. It is
/// the crate's second process start. Its child starts with the default
/// signal mask like every child the launch starts — whatever webprobe
/// blocks in its own threads, and whatever was left blocked for webprobe
/// itself — so the caller only sets the arguments, the environment and
/// the streams, and runs it.
pub fn launch_tool(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    use std::os::unix::process::CommandExt as _;
    let mut command = std::process::Command::new(program);
    // SAFETY: the hook calls only the async-signal-safe mask
    // functions and allocates nothing.
    unsafe {
        command.pre_exec(Program::default_signal_mask);
    }
    command
}

/// The group of the bounded tool now running, 0 when none is.
static BOUNDED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Kills the group of a [`launch_bounded`] still running: for the exit
/// that does not return to the thread waiting on it. One runs at a time,
/// which its one caller sees to.
pub fn end_bounded() {
    let group = BOUNDED.swap(0, std::sync::atomic::Ordering::SeqCst);
    if group > 0 {
        // SAFETY: signals the group the running child leads.
        unsafe { libc::kill(-group, libc::SIGKILL) };
    }
}

/// Runs a tool that is no browser, outside any grant and the budget, and
/// answers what it printed: the `op` read of the solving step's key, made
/// while a browser is up, where no grant can be reached. The crate's third
/// process start. The child gets `env` and nothing else, leads a group of
/// its own and starts with the default signal mask; its stderr is dropped
/// unread. At `bound` the whole group is killed, and what it left behind
/// is killed too when it ends in time; a process that left the group is
/// not reached. `Ok(None)` is a tool that did not
/// answer within the bound; `Ok(Some)` carries whether it exited zero and
/// at most `cap` bytes of its output.
pub fn launch_bounded(
    program: &str,
    args: &[&str],
    env: &[(&str, std::ffi::OsString)],
    cap: u64,
    bound: std::time::Duration,
) -> std::io::Result<Option<(bool, Vec<u8>)>> {
    use std::io::Read as _;
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: the hook calls only the async-signal-safe mask
    // functions and allocates nothing.
    unsafe {
        command.pre_exec(Program::default_signal_mask);
    }
    let until = std::time::Instant::now() + bound;
    let mut child = command.spawn()?;
    BOUNDED.store(child.id() as i32, std::sync::atomic::Ordering::SeqCst);
    let out = child.stdout.take();
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut read = Vec::new();
        if let Some(out) = out {
            let _ = out.take(cap).read_to_end(&mut read);
        }
        let _ = tell.send(read);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(why) => {
                end_bounded();
                return Err(why);
            }
        }
        if std::time::Instant::now() >= until {
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    end_bounded();
    let Some(status) = status else {
        let _ = child.wait();
        return Ok(None);
    };
    let left = until.saturating_duration_since(std::time::Instant::now());
    Ok(told
        .recv_timeout(left.max(std::time::Duration::from_secs(1)))
        .ok()
        .map(|read| (status.success(), read)))
}

/// Starts `program` for the holder of `grant`: the crate's launch under
/// a grant. On Linux the child joins the grant's scope between fork and
/// exec, so nothing it runs is ever outside the budget, and a grant
/// without a scope refuses. On darwin, which has no cgroups, the child
/// is demoted to background QoS or killed. On both the child starts
/// with the default signal mask, whatever the caller blocked.
pub fn launch(grant: &Grant<'_>, program: Program) -> Result<Child, Error> {
    use std::os::unix::process::CommandExt as _;
    let mut command = std::process::Command::new(&program.path);
    let [input, output, error] = program.streams;
    command
        .args(&program.args)
        .stdin(input.stdio())
        .stdout(output.stdio())
        .stderr(error.stdio());
    if let Some(env) = &program.env {
        command.env_clear().envs(env.iter().map(|(k, v)| (k, v)));
    }
    if program.own_group {
        command.process_group(0);
    }
    let mount_pairs = program.mounts.clone();
    let stdout_fd = program.stdout_fd;
    let stderr_fd = program.stderr_fd;
    let program = program.path;
    let failed = |why: String| Error::Launch {
        program: program.clone(),
        why,
    };
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;
        let Some(scope) = grant.scope() else {
            return Err(failed(
                "the grant has no scope to place the child in".to_string(),
            ));
        };
        // One file on cgroup v2; one per hierarchy on cgroup v1.
        let procs = scope
            .procs_files()
            .iter()
            .map(|file| CString::new(file.as_os_str().as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| failed(e.to_string()))?;
        let mounts = program_mounts(&mount_pairs).map_err(failed)?;
        // SAFETY: the hook calls only open, write, close, dup2, unshare
        // and mount, which are async-signal-safe and allocate nothing;
        // the mount paths were converted before the fork.
        unsafe {
            command.pre_exec(move || {
                Program::default_signal_mask()?;
                for file in &procs {
                    join_scope(file)?;
                }
                if let Some(fd) = stdout_fd {
                    // SAFETY: a plain descriptor number the caller kept
                    // open for exactly this dup2.
                    if libc::dup2(fd, libc::STDOUT_FILENO) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if let Some(fd) = stderr_fd {
                    // SAFETY: a plain descriptor number the caller kept
                    // open for exactly this dup2.
                    if libc::dup2(fd, libc::STDERR_FILENO) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                private_mounts(&mounts)
            });
        }
        command
            .spawn()
            .map_err(|e| failed(format!("placing it in {}: {e}", scope.rel())))
    }
    #[cfg(target_os = "macos")]
    {
        if !mount_pairs.is_empty() {
            return Err(failed(
                "a private mount namespace is linux-only; this program names mounts".to_string(),
            ));
        }
        let _ = grant;
        if let Some(fd) = stdout_fd {
            use std::os::fd::FromRawFd;
            // SAFETY: as for stderr below: the caller's descriptor,
            // borrowed and never dropped here.
            let borrowed = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
            command.stdout(std::process::Stdio::from(&*borrowed));
        }
        if let Some(fd) = stderr_fd {
            use std::os::fd::FromRawFd;
            // SAFETY: the descriptor belongs to the caller, who keeps
            // its file open through this call; the wrapper never drops
            // it. `Stdio::from(&File)` dups it.
            let borrowed = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
            command.stderr(std::process::Stdio::from(&*borrowed));
        }
        // SAFETY: the hook calls only the async-signal-safe mask
        // functions and allocates nothing.
        unsafe {
            command.pre_exec(|| Program::default_signal_mask());
        }
        let mut child = command.spawn().map_err(|e| failed(e.to_string()))?;
        // The child runs briefly at normal priority; a failed demotion
        // ends it rather than letting it run unthrottled.
        if let Err(e) = crate::cgroup::background_qos(child.id() as i32) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failed(e.to_string()));
        }
        Ok(child)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (grant, &mut command);
        Err(failed(
            "this platform has no way to bound a child".to_string(),
        ))
    }
}

/// Moves the calling process into the cgroup whose `cgroup.procs` is
/// `procs`. Runs in the forked child: no allocation, no locks.
#[cfg(target_os = "linux")]
fn join_scope(procs: &std::ffi::CStr) -> std::io::Result<()> {
    // SAFETY: a valid NUL-terminated path and a one-byte static buffer.
    unsafe {
        let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let written = libc::write(fd, b"0".as_ptr().cast(), 1);
        let error = std::io::Error::last_os_error();
        libc::close(fd);
        if written == 1 { Ok(()) } else { Err(error) }
    }
}

/// The mount pairs as the child's hook consumes them: converted here,
/// where allocation is allowed, so the hook itself never allocates.
#[cfg(target_os = "linux")]
fn program_mounts(
    pairs: &[(PathBuf, PathBuf)],
) -> Result<Vec<(std::ffi::CString, std::ffi::CString)>, String> {
    use std::os::unix::ffi::OsStrExt;
    pairs
        .iter()
        .map(|(source, target)| {
            let one = std::ffi::CString::new(source.as_os_str().as_bytes())
                .map_err(|e| format!("{}: {e}", source.display()))?;
            let two = std::ffi::CString::new(target.as_os_str().as_bytes())
                .map_err(|e| format!("{}: {e}", target.display()))?;
            Ok((one, two))
        })
        .collect()
}

/// Enters a private mount namespace and binds each source over its
/// target inside it. Runs in the forked, single-threaded child after
/// it joined the scope; the namespace ends with the child, and no
/// mount happens in the caller's.
#[cfg(target_os = "linux")]
fn private_mounts(mounts: &[(std::ffi::CString, std::ffi::CString)]) -> std::io::Result<()> {
    if mounts.is_empty() {
        return Ok(());
    }
    // SAFETY: unshare and mount take only flags and NUL-terminated
    // strings; no allocation and no locks between fork and exec.
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let root = b"/\0";
        if libc::mount(
            std::ptr::null(),
            root.as_ptr().cast(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        for (source, target) in mounts {
            if libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}
