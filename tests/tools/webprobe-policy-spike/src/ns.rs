//! The private mount namespace and the one bind inside it. The bind is
//! visible only to this process and its children, and the namespace
//! ends with them.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Unshares the mount namespace and makes every mount in it private,
/// so nothing mounted here propagates back to the host.
pub(crate) fn enter_private() -> Result<(), String> {
    // SAFETY: unshare and mount take only flags and NUL-terminated
    // strings; the process is single-threaded here.
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(format!(
                "unshare(CLONE_NEWNS): {}",
                std::io::Error::last_os_error()
            ));
        }
        let root = c"/";
        if libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(format!(
                "making / private: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

pub(crate) fn describe() -> Result<String, String> {
    let link = |pid: &str| {
        let path = format!("/proc/{pid}/ns/mnt");
        fs::read_link(&path)
            .map(|t| t.display().to_string())
            .map_err(|e| format!("{path}: {e}"))
    };
    Ok(format!(
        "mount namespace: this process {}, host (pid 1) {}; / propagation private",
        link("self")?,
        link("1")?
    ))
}

fn cstring(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn bind(source: &Path, target: &Path) -> Result<(), String> {
    let (source_c, target_c) = (cstring(source)?, cstring(target)?);
    // SAFETY: valid NUL-terminated paths; no data argument.
    let done = unsafe {
        libc::mount(
            source_c.as_ptr(),
            target_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if done != 0 {
        return Err(format!(
            "mount --bind {} {}: {}",
            source.display(),
            target.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub(crate) fn unbind(target: &Path) -> Result<(), String> {
    let target_c = cstring(target)?;
    // SAFETY: a valid NUL-terminated path.
    if unsafe { libc::umount2(target_c.as_ptr(), 0) } != 0 {
        return Err(format!(
            "umount {}: {}",
            target.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// The mountinfo lines of `pid` whose mount point is `target`.
pub(crate) fn mount_lines(target: &Path, pid: &str) -> Result<String, String> {
    let path = format!("/proc/{pid}/mountinfo");
    let text = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let wanted = target.to_string_lossy();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.split(' ').nth(4) == Some(wanted.as_ref()))
        .collect();
    Ok(if lines.is_empty() {
        format!("no mount at {wanted}")
    } else {
        lines.join(" || ")
    })
}

/// A directory's entries, or why it cannot be listed.
pub(crate) fn listing(dir: &Path) -> String {
    match fs::read_dir(dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            format!("[{}]", names.join(", "))
        }
        Err(e) => format!("unlistable: {e}"),
    }
}
