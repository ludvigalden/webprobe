// The fault-injection preload library, compiled by the fixture harness
// with `rustc --crate-type=cdylib` into its scratch directory and
// loaded through `LD_PRELOAD` for the suite's `fault=` cases. It makes
// two kernel interfaces fail on demand, so the vet run id's entropy
// and clock refusals are witnessed through the real binary instead of
// only at the crate seam; the product carries no fault-injection
// switch, the failure is injected here at the dynamic-link boundary
// the binary genuinely calls through.
//
// The library is inert unless `WEBPROBE_FIXTURES_FAULT` names a mode:
//
// - `entropy` — `getrandom` refuses `ENOSYS` for the run id's exact
//   10-byte read (other sizes pass through, so the loader's own random
//   seeding still works);
// - `clock` — `CLOCK_REALTIME` reads one second before the epoch,
//   which no ULID timestamp can carry.
//
// Every other call, of either symbol, reaches the kernel untouched
// through the raw `syscall` entry, which this library does not
// interpose. It stays a fixture-suite support file, never a crate
// member: nothing compiles or lints it but the harness's `rustc`.

use std::ffi::{c_int, c_uint, c_void};

#[cfg(target_arch = "aarch64")]
mod sys {
    pub const GETRANDOM: i64 = 278;
    pub const CLOCK_GETTIME: i64 = 113;
}
#[cfg(target_arch = "x86_64")]
mod sys {
    pub const GETRANDOM: i64 = 318;
    pub const CLOCK_GETTIME: i64 = 228;
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("the preload library knows the syscall numbers of aarch64 and x86_64 only");

const ENOSYS: i32 = 38;
const CLOCK_REALTIME: i32 = 0;

unsafe extern "C" {
    fn __errno_location() -> *mut i32;
    fn syscall(number: i64, ...) -> i64;
}

/// The mode the interposer is armed with, read per call.
fn armed(mode: &str) -> bool {
    std::env::var("WEBPROBE_FIXTURES_FAULT").as_deref() == Ok(mode)
}

/// The bytes one `Ulid::fresh` draws; the only read that refuses.
const RUN_ID_ENTROPY: usize = 10;

/// glibc's `getrandom`, interposed for the `entropy` mode.
#[unsafe(no_mangle)]
pub extern "C" fn getrandom(buffer: *mut c_void, length: usize, flags: c_uint) -> isize {
    if armed("entropy") && length == RUN_ID_ENTROPY {
        unsafe {
            *__errno_location() = ENOSYS;
        }
        return -1;
    }
    unsafe { syscall(sys::GETRANDOM, buffer, length, flags) as isize }
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

/// glibc's `clock_gettime`, interposed for the `clock` mode. Only the
/// realtime clock is faked; monotonic clocks (timers, `Instant`) pass
/// through, so the binary keeps running until its wall-clock read.
#[unsafe(no_mangle)]
pub extern "C" fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int {
    if armed("clock") && clock == CLOCK_REALTIME {
        unsafe {
            *time = Timespec {
                tv_sec: -1,
                tv_nsec: 0,
            };
        }
        return 0;
    }
    unsafe { syscall(sys::CLOCK_GETTIME, clock, time) as c_int }
}
