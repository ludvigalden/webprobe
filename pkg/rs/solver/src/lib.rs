//! The solving step: the service client, the solve ledger
//! (per-process ceiling, per-target limit, repeats) and the challenge
//! pass. Limits fail closed and are named in their errors.

mod ledger;
mod pass;
mod service;

pub use ledger::{Kind, Ledger, Stop, Target, Ticket};
pub use pass::{Found, KEY_WAIT, Later, Site, Solver, SolverLaunch};
pub use service::{Client, PRODUCTION, Solution, SolveError, Task};

/// Whether a browser is left to report itself as automation. It is
/// exactly when no launch carrying the solving step is with it: a launch
/// that carries the step keeps the browser from reporting itself, and
/// one without it does not. This is the one statement of that rule. The
/// launch's switch and the page's script patch both read it, so they
/// cannot disagree, and nothing else decides how a browser presents
/// automation.
pub fn automation_reported(launch: Option<&SolverLaunch>) -> bool {
    launch.is_none()
}

/// The environment variable holding the solving step's API key. When it
/// is set and not empty, the step is applied; when it is not, nothing is
/// ever sent to the service.
pub const KEY_ENV: &str = "CAPSOLVER_API_KEY";

// The numeric bounds are the plan crate's one limit table.
pub use webprobe_plan::policy::{
    SOLVER_MAX_SOLVES_DEFAULT as DEFAULT_MAX_SOLVES, SOLVER_POLL_MS as POLL_MS,
    SOLVER_REPEATS_ALLOWED as REPEATS_ALLOWED, SOLVER_REQUEST_TIMEOUT_MS as REQUEST_TIMEOUT_MS,
    SOLVER_TARGET_ATTEMPTS as TARGET_ATTEMPTS,
};

/// The proxy a challenge task names, in the service's form: a `proxy`
/// url without its userinfo, as `http:host:port`, followed by the
/// credential's `user:password` when the run declared one. An `https`
/// proxy is sent as `http`: the service documents no other form for it.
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
