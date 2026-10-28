//! The darwin probe: totals from sysctl, with every core counted
//! equally. Darwin has no cgroups, no `MemAvailable` and no PSI; until a
//! darwin source for the host guard exists, the probe refuses rather
//! than admit without one.

use std::ffi::CStr;
use std::path::PathBuf;

use super::HostProbe;
use crate::Error;

pub(super) fn probe_darwin() -> Result<HostProbe, Error> {
    let memsize = sysctl_u64(c"hw.memsize")?;
    let cpus = sysctl_u64(c"hw.logicalcpu")?;
    if memsize == 0 || cpus == 0 {
        return Err(refusal(c"hw.memsize", "a zero host total"));
    }
    Err(refusal(
        c"kern.memorystatus_vm_pressure_level",
        "no darwin source for the memory guard is implemented",
    ))
}

fn refusal(name: &CStr, why: &str) -> Error {
    Error::ProbeUnreadable {
        path: PathBuf::from(format!("sysctl:{}", name.to_string_lossy())),
        why: why.to_string(),
    }
}

fn sysctl_u64(name: &CStr) -> Result<u64, Error> {
    let mut value: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: `name` is NUL-terminated and `value`/`len` describe a
    // valid, writable buffer of `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(refusal(name, &std::io::Error::last_os_error().to_string()));
    }
    // A 4-byte answer fills only part of the buffer; take it as such.
    match len {
        8 => Ok(value),
        4 => Ok(u64::from(u32::from_ne_bytes(
            value.to_ne_bytes()[..4].try_into().unwrap_or([0; 4]),
        ))),
        n => Err(refusal(name, &format!("a {n}-byte answer"))),
    }
}
