//! The solve ledger: what stands between a challenge and a paid solve.
//!
//! Three limits, each fail-closed and each named in the error it
//! raises. The per-process ceiling bounds what one run can spend. The
//! per-target limit gives one host two attempts, however they are
//! reached. Repeat detection counts a challenge that came back after a
//! solve that reported success: a site that keeps asking is stopped,
//! never answered again.

use std::collections::HashMap;

use crate::{DEFAULT_MAX_SOLVES, KEY_ENV, REPEATS_ALLOWED, TARGET_ATTEMPTS};

/// The kind of challenge a page put up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Cloudflare's full-page challenge: the interstitial that holds
    /// the document until the visitor is cleared.
    CloudflareChallenge,
    /// A Cloudflare Turnstile widget on a page.
    Turnstile,
    /// A Google reCAPTCHA v2 widget on a page.
    RecaptchaV2,
    /// An hCaptcha widget on a page.
    Hcaptcha,
}

impl Kind {
    /// Every kind, in the order the page probe reports them.
    pub const ALL: [Kind; 4] = [
        Kind::CloudflareChallenge,
        Kind::Turnstile,
        Kind::RecaptchaV2,
        Kind::Hcaptcha,
    ];

    /// The kind as printed in log lines and errors.
    pub fn spelling(self) -> &'static str {
        match self {
            Kind::CloudflareChallenge => "cloudflare-challenge",
            Kind::Turnstile => "turnstile",
            Kind::RecaptchaV2 => "recaptcha-v2",
            Kind::Hcaptcha => "hcaptcha",
        }
    }

    /// The kind a page probe's spelling names, or `None`.
    pub fn from_spelling(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.spelling() == word)
    }

    /// The kind as a sentence names it: "the Cloudflare challenge page".
    pub fn noun(self) -> &'static str {
        match self {
            Kind::CloudflareChallenge => "the Cloudflare challenge page",
            Kind::Turnstile => "a Turnstile widget",
            Kind::RecaptchaV2 => "a reCAPTCHA v2 widget",
            Kind::Hcaptcha => "an hCaptcha widget",
        }
    }
}

/// One challenge as the page showed it: the host that put it up and its
/// kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Target {
    pub host: String,
    pub kind: Kind,
}

/// A solve attempt the ledger admitted: its place among the process's
/// solves, and among the host's attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ticket {
    /// This solve's number in the process, from 1.
    pub index: usize,
    /// The per-process ceiling.
    pub of: usize,
    /// This solve's number among the host's attempts, from 1.
    pub attempt: usize,
}

/// Why nothing was solved, or why solving stopped. Each message is
/// whole on its own: it names the host, the challenge and the count,
/// so a reader knows the site kept asking and that nothing more is
/// spent. The CapSolver key is never part of one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Stop {
    /// The environment holds no CapSolver key, so nothing was sent.
    #[error(
        "{noun} is on {host} and it was not solved: {KEY_ENV} is not in the environment, \
         so no solve was sent"
    )]
    NoKey {
        host: String,
        kind: Kind,
        noun: &'static str,
    },
    /// The per-process ceiling is reached.
    #[error(
        "{noun} is on {host} and it was not solved: this run already started {attempts} \
         automatic solve(s), its per-process ceiling ({max_solves}), so nothing more is sent \
         in it"
    )]
    Ceiling {
        host: String,
        kind: Kind,
        noun: &'static str,
        attempts: usize,
        max_solves: usize,
    },
    /// The same challenge came back on the host after a solve that had
    /// reported success, once more than is tolerated.
    #[error(
        "stopped: {host} kept asking: {noun} came back {repeats} time(s) after {attempts} \
         solve attempt(s) had reported success; the per-target limit is {limit} attempts, so \
         none is started and nothing more is sent for {host} in this run"
    )]
    Repeat {
        host: String,
        kind: Kind,
        noun: &'static str,
        attempts: usize,
        repeats: usize,
        limit: usize,
    },
    /// The host already had its attempts, however they were reached.
    #[error(
        "stopped: {host} asked again: {noun} is on it after {attempts} solve attempt(s), \
         the per-target limit ({limit}), so a third is never started and nothing more is \
         sent for {host} in this run"
    )]
    TargetLimit {
        host: String,
        kind: Kind,
        noun: &'static str,
        attempts: usize,
        limit: usize,
    },
    /// The vendor failed the attempt. A failed solve is never retried.
    #[error(
        "the solve of {noun} on {host} failed (attempt {attempt} of at most {max_solves} in \
         this run): {why}; a failed solve is never retried"
    )]
    SolverFailed {
        host: String,
        kind: Kind,
        noun: &'static str,
        attempt: usize,
        max_solves: usize,
        why: String,
    },
    /// Nothing is sent, because no documented CapSolver task can solve
    /// this challenge here; `why` says what is missing.
    #[error("{noun} is on {host} and it was not solved: {why}")]
    Unsolvable {
        host: String,
        kind: Kind,
        noun: &'static str,
        why: String,
    },
}

impl Target {
    /// A challenge the page probe found: the host that put it up and
    /// its kind.
    pub fn new(host: impl Into<String>, kind: Kind) -> Self {
        Self {
            host: host.into(),
            kind,
        }
    }
}

impl Stop {
    /// The challenge's kind.
    pub fn kind(&self) -> Kind {
        match self {
            Stop::NoKey { kind, .. }
            | Stop::Ceiling { kind, .. }
            | Stop::Repeat { kind, .. }
            | Stop::TargetLimit { kind, .. }
            | Stop::SolverFailed { kind, .. }
            | Stop::Unsolvable { kind, .. } => *kind,
        }
    }

    /// The host the stop names.
    pub fn host(&self) -> &str {
        match self {
            Stop::NoKey { host, .. }
            | Stop::Ceiling { host, .. }
            | Stop::Repeat { host, .. }
            | Stop::TargetLimit { host, .. }
            | Stop::SolverFailed { host, .. }
            | Stop::Unsolvable { host, .. } => host,
        }
    }

    /// Whether a limit, not a missing key or an unsolvable challenge,
    /// stopped the solving.
    pub fn is_limit(&self) -> bool {
        matches!(
            self,
            Stop::Ceiling { .. } | Stop::Repeat { .. } | Stop::TargetLimit { .. }
        )
    }
}

/// One host's count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    attempts: usize,
    repeats: usize,
    /// The last attempt's kind and whether it reported success.
    last: Option<(Kind, bool)>,
}

/// What a process may spend on solves, and what each host has had.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ledger {
    keyed: bool,
    max_solves: usize,
    spent: usize,
    targets: HashMap<String, Tally>,
}

impl Ledger {
    /// A ledger for a process: `keyed` says whether the environment
    /// holds a CapSolver key; `max_solves` is the per-process ceiling.
    pub fn new(keyed: bool, max_solves: usize) -> Self {
        Self {
            keyed,
            max_solves,
            spent: 0,
            targets: HashMap::new(),
        }
    }

    /// A ledger with the default ceiling.
    pub fn with_default_ceiling(keyed: bool) -> Self {
        Self::new(keyed, DEFAULT_MAX_SOLVES)
    }

    /// Whether the environment holds a CapSolver key.
    pub fn keyed(&self) -> bool {
        self.keyed
    }

    /// The per-process ceiling.
    pub fn max_solves(&self) -> usize {
        self.max_solves
    }

    /// How many solves this process has started.
    pub fn spent(&self) -> usize {
        self.spent
    }

    /// Admit one solve attempt for `target`, or say what stops it.
    /// Nothing is sent here; an admitted attempt is counted as spent
    /// from here on, whatever the vendor then answers. A challenge
    /// observed again after a solve that reported success is counted as
    /// a repeat before anything else is judged.
    pub fn admit(&mut self, target: &Target) -> Result<Ticket, Stop> {
        let noun = target.kind.noun();
        if !self.keyed {
            return Err(Stop::NoKey {
                host: target.host.clone(),
                kind: target.kind,
                noun,
            });
        }
        let tally = self.targets.entry(target.host.clone()).or_default();
        if tally.last == Some((target.kind, true)) {
            tally.repeats += 1;
        }
        if tally.repeats > REPEATS_ALLOWED {
            return Err(Stop::Repeat {
                host: target.host.clone(),
                kind: target.kind,
                noun,
                attempts: tally.attempts,
                repeats: tally.repeats,
                limit: TARGET_ATTEMPTS,
            });
        }
        if tally.attempts >= TARGET_ATTEMPTS {
            return Err(Stop::TargetLimit {
                host: target.host.clone(),
                kind: target.kind,
                noun,
                attempts: tally.attempts,
                limit: TARGET_ATTEMPTS,
            });
        }
        if self.spent >= self.max_solves {
            return Err(Stop::Ceiling {
                host: target.host.clone(),
                kind: target.kind,
                noun,
                attempts: self.spent,
                max_solves: self.max_solves,
            });
        }
        self.spent += 1;
        tally.attempts += 1;
        Ok(Ticket {
            index: self.spent,
            of: self.max_solves,
            attempt: tally.attempts,
        })
    }

    /// Record how an admitted attempt on `host` ended: `solved` says
    /// whether the vendor reported success.
    pub fn settle(&mut self, host: &str, kind: Kind, solved: bool) {
        if let Some(tally) = self.targets.get_mut(host) {
            tally.last = Some((kind, solved));
        }
    }
}
