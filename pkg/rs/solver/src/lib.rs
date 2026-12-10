//! The automatic challenge solver: the CapSolver client, the solve
//! ledger (per-process ceiling, per-target limit, repeats) and the
//! challenge pass. Limits fail closed and are named in their errors.

mod capsolver;
mod ledger;
mod pass;

pub use capsolver::{Client, PRODUCTION, Solution, SolveError, Task};
pub use ledger::{Kind, Ledger, Stop, Target, Ticket};
pub use pass::{Found, Site, Solver, SolverLaunch};

/// The environment variable holding the CapSolver API key. When it is
/// set and not empty, challenges are solved; when it is not, nothing is
/// ever sent to CapSolver.
pub const KEY_ENV: &str = "CAPSOLVER_API_KEY";

// The numeric bounds are the plan crate's one limit table.
pub use webprobe_plan::policy::{
    SOLVER_MAX_SOLVES_DEFAULT as DEFAULT_MAX_SOLVES, SOLVER_POLL_MS as POLL_MS,
    SOLVER_REPEATS_ALLOWED as REPEATS_ALLOWED, SOLVER_REQUEST_TIMEOUT_MS as REQUEST_TIMEOUT_MS,
    SOLVER_TARGET_ATTEMPTS as TARGET_ATTEMPTS,
};

/// The proxy a challenge task names, in the vendor's form: a `proxy`
/// url without its userinfo, as `http:host:port`, followed by the
/// credential's `user:password` when the run declared one. An `https`
/// proxy is sent as `http`: the vendor documents no other form for it.
pub fn proxy_string(url: &str, credential: Option<&str>) -> String {
    let authority = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let credential = credential.map(str::trim).filter(|value| !value.is_empty());
    match credential {
        Some(credential) => format!("http:{authority}:{credential}"),
        None => format!("http:{authority}"),
    }
}

/// The host of a page URL, with its port when it names one and without
/// userinfo: what the per-target limit counts by.
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    match host.strip_prefix('[') {
        // An IPv6 literal: its brackets, and the port outside them, go.
        Some(literal) => literal.split_once(']').map_or(literal, |(host, _)| host),
        None => host,
    }
}
