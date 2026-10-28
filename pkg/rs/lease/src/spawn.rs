//! The one way a process is started: under a grant, inside the grant's
//! budget before the program runs. Browsers and providers both come
//! through here.

use std::path::PathBuf;
use std::process::Child;

use crate::Error;
use crate::grant::Grant;

/// Starts `command` for the holder of `grant`, the crate's only
/// launch. On Linux the child joins the grant's scope between fork and
/// exec, so nothing it runs is ever outside the budget, and a grant
/// without a scope refuses. On darwin, which has no cgroups, the child
/// is demoted to background QoS or killed.
pub fn launch(grant: &Grant<'_>, mut command: std::process::Command) -> Result<Child, Error> {
    let program = PathBuf::from(command.get_program());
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
