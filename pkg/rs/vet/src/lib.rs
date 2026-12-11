//! Vetting a probe document without a browser, a lease or a network:
//! the one vet implementation the `webprobe` binary and every embedding
//! host share. It reads the host only through [`HostFs`], so it builds
//! for targets with no native filesystem; `std` only, no threads.

#![forbid(unsafe_code)]

pub mod cores;
pub mod host;
pub mod jar;
mod reader;
mod request;
pub mod schema;
mod stdfs;
mod values;

pub use reader::BuiltinReader;
pub use request::{
    Accepted, Budget, BudgetSource, Engine, Facts, Fault, ProviderCheck, Read, Reader, ReserveCap,
    SiteOrigin, VetPolicy, VetReport, VetRequest, class_source_spelling, vet,
};
pub use stdfs::StdFs;
pub use webprobe_plan::fs::lexical;
pub use webprobe_plan::{HostFs, NoFs};
pub use webprobe_report::Refusal;

/// The lowercase hex SHA-256 of `bytes`: the digest every host file and
/// document is recorded by.
pub fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Every `provider` step of a program, with its site, in program order.
pub fn provider_calls(steps: &[webprobe_plan::Step]) -> Vec<(String, webprobe_plan::Site)> {
    fn walk(steps: &[webprobe_plan::Step], found: &mut Vec<(String, webprobe_plan::Site)>) {
        for step in steps {
            if let webprobe_plan::Step::Provider { site, provider, .. } = step {
                found.push((provider.clone(), site.clone()));
            }
            if let Some(children) = step.children() {
                walk(children, found);
            }
            if let webprobe_plan::Step::If {
                then, otherwise, ..
            } = step
            {
                walk(then, found);
                walk(otherwise, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(steps, &mut found);
    found
}

/// Every `secret` step of a program that names a command source, with
/// the reference it spells and its site, in program order. The
/// built-in sources — `op://…` and `env:NAME` — need no declaration and
/// are not listed.
pub fn secret_sources(steps: &[webprobe_plan::Step]) -> Vec<(String, String, webprobe_plan::Site)> {
    fn walk(steps: &[webprobe_plan::Step], found: &mut Vec<(String, String, webprobe_plan::Site)>) {
        for step in steps {
            if let webprobe_plan::Step::Secret {
                reference, site, ..
            } = step
                && let Ok(parsed) = webprobe_plan::parse_secret(reference)
                && let webprobe_plan::SecretSource::Command(name) = parsed.source
            {
                found.push((name, reference.clone(), site.clone()));
            }
            if let Some(children) = step.children() {
                walk(children, found);
            }
            if let webprobe_plan::Step::If {
                then, otherwise, ..
            } = step
            {
                walk(then, found);
                walk(otherwise, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(steps, &mut found);
    found
}
