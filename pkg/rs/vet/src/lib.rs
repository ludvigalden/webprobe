//! Vetting a probe document without a browser, a lease or a network:
//! the one vet implementation the `webprobe` binary and every embedding
//! host share. It reads the host only through [`HostFs`], so it builds
//! for targets with no native filesystem; `std` only, no threads.

#![forbid(unsafe_code)]

mod stdfs;

pub use stdfs::StdFs;
pub use webprobe_plan::fs::lexical;
pub use webprobe_plan::{HostFs, NoFs};
