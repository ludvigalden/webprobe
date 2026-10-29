//! The one way a process is started: under a grant, inside the grant's
//! budget before the program runs. Browsers and providers both come
//! through here.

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

/// A program to start under a grant: its path, arguments, environment
/// and streams. Callers describe the child; only [`launch`] turns the
/// description into a process, so no other code builds one.
#[derive(Clone, Debug)]
pub struct Program {
    path: PathBuf,
    args: Vec<OsString>,
    /// `None` inherits the caller's environment.
    env: Option<Vec<(OsString, OsString)>>,
    /// Standard input, output and error, in descriptor order.
    streams: [Stream; 3],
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

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

/// Starts `program` for the holder of `grant`, the crate's only
/// launch. On Linux the child joins the grant's scope between fork and
/// exec, so nothing it runs is ever outside the budget, and a grant
/// without a scope refuses. On darwin, which has no cgroups, the child
/// is demoted to background QoS or killed.
pub fn launch(grant: &Grant<'_>, program: Program) -> Result<Child, Error> {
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
        let procs = CString::new(scope.procs_file().as_os_str().as_bytes())
            .map_err(|e| failed(e.to_string()))?;
        // SAFETY: the hook calls only open, write and close, which are
        // async-signal-safe and allocate nothing.
        unsafe {
            command.pre_exec(move || join_scope(&procs));
        }
        command
            .spawn()
            .map_err(|e| failed(format!("placing it in {}: {e}", scope.rel())))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = grant;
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
