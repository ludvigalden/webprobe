//! The challenge pass: what one navigation does about the challenges
//! it lands on. The decisions are here, behind the [`Site`] trait's
//! browser operations; the driver supplies the page.

use std::time::{Duration, Instant};

use crate::TARGET_ATTEMPTS;
use crate::ledger::{Kind, Ledger, Stop, Target};
use crate::service::{Client, Solution, Task};

/// What a launched browser is given for solving challenges: whether the
/// environment holds the key, the per-process ceiling, the client
/// (absent when no key is held) and the proxy the browser process runs
/// through, when the run declared one. A browser launched without one
/// reports itself as automation ([`crate::automation_reported`]).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SolverLaunch {
    pub keyed: bool,
    pub max_solves: usize,
    pub client: Option<Client>,
    pub proxy: Option<String>,
}

impl SolverLaunch {
    /// A launch from the key the environment held (`None` when it held
    /// none) and the ceiling.
    pub fn new(key: Option<String>, max_solves: usize) -> Self {
        Self {
            keyed: key.is_some(),
            max_solves,
            client: key.map(Client::production),
            proxy: None,
        }
    }
}

/// What a page probe found: the page's URL, the challenge's kind and
/// the widget's sitekey, empty when the page names none.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Found {
    pub url: String,
    pub kind: Kind,
    pub sitekey: String,
}

impl Found {
    pub fn new(url: impl Into<String>, kind: Kind, sitekey: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            kind,
            sitekey: sitekey.into(),
        }
    }

    /// Whether the page is the challenge: the document asked for is not
    /// on it until the challenge is passed. A widget sits on the real
    /// page, which the navigation has already reached.
    pub fn blocking(&self) -> bool {
        self.kind == Kind::CloudflareChallenge
    }
}

/// The solving state of one launched browser: its ledger, the service
/// client, and the lines the tool's log takes.
#[derive(Debug)]
#[non_exhaustive]
pub struct Solver {
    ledger: Ledger,
    client: Option<Client>,
    proxy: Option<String>,
    /// The launch this browser was given, kept so that what it decides
    /// for the browser is read from one place.
    launch: SolverLaunch,
    pub log: Vec<String>,
}

/// The browser side of a pass: what the page shows and takes.
pub trait Site {
    type Error;
    /// Find the challenge on the page, when there is one.
    fn probe(&mut self) -> Result<Option<Found>, Self::Error>;
    /// The task for the Cloudflare challenge page `found`, solved
    /// through `proxy`.
    fn challenge_task(&mut self, found: &Found, proxy: &str) -> Result<Task, Self::Error>;
    /// Apply what a solve returned to the page. Answers a note for the
    /// attempt's log line, empty when there is nothing to add.
    fn apply(&mut self, task: &Task, solution: &Solution) -> Result<String, Self::Error>;
    /// Load the page again, as a browser's reload does.
    fn reload(&mut self) -> Result<(), Self::Error>;
}

impl Solver {
    pub fn new(launch: SolverLaunch) -> Self {
        let keyed = launch.keyed && launch.client.is_some();
        Self {
            ledger: Ledger::new(keyed, launch.max_solves),
            client: launch.client.clone(),
            proxy: launch.proxy.clone(),
            launch,
            log: Vec::new(),
        }
    }

    /// The launch this browser was given.
    pub fn launch(&self) -> &SolverLaunch {
        &self.launch
    }

    /// Whether a key is held.
    pub fn keyed(&self) -> bool {
        self.ledger.keyed()
    }

    /// How many solves this browser has started.
    pub fn spent(&self) -> usize {
        self.ledger.spent()
    }

    /// The log lines since the last take, oldest first.
    pub fn take_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }

    /// Record why solving stopped: one line in the log, always, and the
    /// error when the challenge blocks the page. A widget is the real
    /// page's own: the navigation stands.
    fn stop<E: From<Stop>>(&mut self, stop: Stop, blocking: bool) -> Result<(), E> {
        self.log.push(format!("solving: {stop}"));
        if blocking {
            return Err(stop.into());
        }
        Ok(())
    }

    /// Admit one attempt for the host, or stop by the ledger's word.
    /// Answers the attempt's number among the host's, or `None` when
    /// nothing was started.
    fn admit<E: From<Stop>>(&mut self, host: &str, kind: Kind) -> Result<Option<usize>, E> {
        match self.ledger.admit(&Target::new(host, kind)) {
            Ok(ticket) => Ok(Some(ticket.attempt)),
            Err(stop) => self
                .stop(stop, kind == Kind::CloudflareChallenge)
                .map(|()| None),
        }
    }

    /// Find a challenge and pass it, within `budget`. Each turn is one
    /// admitted attempt, and the ledger admits at most two for a host:
    /// a site that keeps asking is stopped by name, never answered
    /// again. A widget is solved once and the page is left as it is.
    pub fn pass<S: Site>(&mut self, site: &mut S, budget: Duration) -> Result<(), S::Error>
    where
        S::Error: From<Stop>,
    {
        let started = Instant::now();
        // The last challenge seen, for the stop that ends the pass if
        // the loop ever runs out of turns.
        let (mut host, mut kind) = (String::new(), Kind::CloudflareChallenge);
        for _ in 0..=TARGET_ATTEMPTS {
            let Some(found) = site.probe()? else {
                return Ok(());
            };
            host = crate::host_of(&found.url).to_owned();
            kind = found.kind;
            let blocking = found.blocking();
            // Before anything else: with no key nothing is ever sent, and
            // that is the reason to give, whatever else the challenge
            // would need.
            if !self.ledger.keyed() {
                return self.stop(
                    Stop::NoKey {
                        host: host.clone(),
                        kind,
                        noun: kind.noun(),
                    },
                    blocking,
                );
            }
            let task = match kind {
                Kind::CloudflareChallenge => {
                    let Some(proxy) = self.proxy.clone() else {
                        return self.stop(
                            unsolvable(
                                &host,
                                kind,
                                "the Cloudflare challenge page is solved only through a proxy, \
                                 since the clearance a solve returns is bound to the proxy's \
                                 address, and this browser was launched without one; a \
                                 document's `proxy` has it solved, and a session's browser \
                                 cannot be given one",
                            ),
                            blocking,
                        );
                    };
                    site.challenge_task(&found, &proxy)?
                }
                Kind::HWidget => {
                    return self.stop(
                        unsolvable(
                            &host,
                            kind,
                            "the solving service takes no task for this kind of widget",
                        ),
                        blocking,
                    );
                }
                Kind::Turnstile if !found.sitekey.is_empty() => Task::Turnstile {
                    website_url: found.url.clone(),
                    website_key: found.sitekey.clone(),
                },
                Kind::GWidget if !found.sitekey.is_empty() => Task::GWidget {
                    website_url: found.url.clone(),
                    website_key: found.sitekey.clone(),
                },
                _ => {
                    return self.stop(
                        unsolvable(
                            &host,
                            kind,
                            "the widget names no sitekey, so no task can be built for it",
                        ),
                        blocking,
                    );
                }
            };
            let Some(attempt) = self.admit(&host, kind)? else {
                return Ok(());
            };
            let again = self.solve(
                site,
                &task,
                &host,
                attempt,
                budget.saturating_sub(started.elapsed()),
            )?;
            if !again {
                return Ok(());
            }
            site.reload()?;
        }
        self.stop(
            Stop::TargetLimit {
                host,
                kind,
                noun: kind.noun(),
                attempts: TARGET_ATTEMPTS,
                limit: TARGET_ATTEMPTS,
            },
            true,
        )
    }

    /// Perform the admitted attempt and apply what it solved. Answers
    /// whether the page is to be looked at again.
    fn solve<S: Site>(
        &mut self,
        site: &mut S,
        task: &Task,
        host: &str,
        attempt: usize,
        budget: Duration,
    ) -> Result<bool, S::Error>
    where
        S::Error: From<Stop>,
    {
        let kind = task.kind();
        let started = Instant::now();
        let (solved, index, max_solves) = {
            let solved = self
                .client
                .as_ref()
                .expect("a keyed ledger holds a client")
                .solve(task, budget, &std::thread::sleep);
            self.ledger.settle(host, kind, solved.is_ok());
            (solved, self.ledger.spent(), self.ledger.max_solves())
        };
        let head = format!(
            "solving: solve {index} of at most {max_solves}: attempt {attempt} for {host}: {}",
            kind.noun()
        );
        let solved = match solved {
            Ok(solved) => solved,
            Err(why) => {
                // The attempt's own line is the whole notice: a failed
                // solve is not a limit stopping the run.
                self.log.push(format!("{head}: failed: {why}"));
                return match kind {
                    Kind::CloudflareChallenge => Err(Stop::SolverFailed {
                        host: host.to_owned(),
                        kind,
                        noun: kind.noun(),
                        attempt,
                        max_solves,
                        why: why.to_string(),
                    }
                    .into()),
                    _ => Ok(false),
                };
            }
        };
        let note = site.apply(task, &solved)?;
        self.log.push(format!(
            "{head}: solved in {} ms{note}",
            started.elapsed().as_millis()
        ));
        Ok(kind == Kind::CloudflareChallenge)
    }
}

/// The stop for a challenge no task can solve here.
fn unsolvable(host: &str, kind: Kind, why: &str) -> Stop {
    Stop::Unsolvable {
        host: host.to_owned(),
        kind,
        noun: kind.noun(),
        why: why.to_owned(),
    }
}
