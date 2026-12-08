//! Vetting a probe document without a browser, a lease or a network:
//! the one vet implementation the `webprobe` binary and every embedding
//! host share. It reads the host only through [`HostFs`], so it builds
//! for targets with no native filesystem; `std` only, no threads.

#![forbid(unsafe_code)]

pub mod host;
pub mod jar;
mod stdfs;
mod values;

pub use stdfs::StdFs;
pub use webprobe_plan::fs::lexical;
pub use webprobe_plan::{HostFs, NoFs};

/// The lowercase hex SHA-256 of `bytes`: the digest every host file and
/// document is recorded by.
pub fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
