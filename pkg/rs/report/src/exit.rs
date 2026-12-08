//! The exit table, the verb subsets and the total precedence order.

use std::fmt;
use std::process::ExitCode;

/// A process exit code. Variants are declared in [`TABLE`] order, and
/// each indexes its own row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Exit {
    Pass,
    Fail,
    Invalid,
    Error,
    Infra,
    Vacuous,
    Usage,
    Sigint,
    Sigterm,
}

/// One row of the exit table.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    exit: Exit,
    code: u8,
    name: &'static str,
    meaning: &'static str,
}

impl Row {
    const fn new(exit: Exit, code: u8, name: &'static str, meaning: &'static str) -> Self {
        Self {
            exit,
            code,
            name,
            meaning,
        }
    }

    pub fn exit(&self) -> Exit {
        self.exit
    }

    pub fn code(&self) -> u8 {
        self.code
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn meaning(&self) -> &'static str {
        self.meaning
    }
}

/// Every exit code webprobe can produce, in ascending code order.
pub const TABLE: [Row; 9] = [
    Row::new(
        Exit::Pass,
        0,
        "pass",
        "at least one check executed and every executed check ok or warn; \
         no error, infrastructure failure, leak-scan hit or interrupt",
    ),
    Row::new(
        Exit::Fail,
        1,
        "fail",
        "at least one FAIL, including a fired fail-guard, or a secret \
         leak-scan hit",
    ),
    Row::new(
        Exit::Invalid,
        2,
        "invalid",
        "the document was refused before any lease: reader diagnostics, \
         plan refusals, static vacuity",
    ),
    Row::new(
        Exit::Error,
        3,
        "error",
        "execution error: navigation, locator zero or ambiguous, timeout, \
         loop-bound exhaustion, absent-target read, provider operation error",
    ),
    Row::new(
        Exit::Infra,
        4,
        "infra",
        "infrastructure failure: lease or admission, install, backend, \
         persistence, provider unreachable, over-reservation kill",
    ),
    Row::new(
        Exit::Vacuous,
        5,
        "vacuous",
        "check sites exist but none executed",
    ),
    Row::new(
        Exit::Usage,
        6,
        "usage",
        "command-line misuse, detected before stdin is read",
    ),
    Row::new(
        Exit::Sigint,
        130,
        "interrupted",
        "SIGINT received; the lease was released",
    ),
    Row::new(
        Exit::Sigterm,
        143,
        "interrupted",
        "SIGTERM received; the lease was released",
    ),
];

/// The total order deciding a run's code when several conditions hold:
/// the first raised entry wins. SIGINT and SIGTERM share one rank; a run
/// records only the first signal it receives, so they never compete.
pub const PRECEDENCE: [Exit; 9] = [
    Exit::Usage,
    Exit::Invalid,
    Exit::Sigint,
    Exit::Sigterm,
    Exit::Infra,
    Exit::Error,
    Exit::Fail,
    Exit::Vacuous,
    Exit::Pass,
];

/// Help and version judge nothing and print no verdict; they exit with
/// this code.
pub const HELP_AND_VERSION: Exit = Exit::Pass;

/// The codes a verb that executes nothing is restricted to.
#[derive(Clone, Copy, Debug)]
pub struct Subset {
    verb: &'static str,
    exits: &'static [Exit],
}

impl Subset {
    pub fn verb(&self) -> &'static str {
        self.verb
    }

    pub fn exits(&self) -> &'static [Exit] {
        self.exits
    }
}

/// Verbs that never execute a check cannot produce fail, error or
/// vacuous; every other verb uses the whole table.
pub const SUBSETS: [Subset; 11] = [
    Subset {
        verb: "vet",
        exits: &[
            Exit::Pass,
            Exit::Invalid,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "browsers install",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "browsers list",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "browsers prune",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "prune",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "doctor",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "runs pin",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "status",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    Subset {
        verb: "probe",
        exits: &[
            Exit::Pass,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    // A session is judged over every command it ran: fail, error and
    // vacuous all arise. A refused command never touched the browser,
    // so its refusal stays per-command and the session never exits 2.
    Subset {
        verb: "session",
        exits: &[
            Exit::Pass,
            Exit::Fail,
            Exit::Error,
            Exit::Infra,
            Exit::Vacuous,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
    // A diff judges two captured runs: it finds differences (fail) or
    // none (pass), and a run artifact it cannot read is invalid, never
    // a degraded comparison.
    Subset {
        verb: "diff",
        exits: &[
            Exit::Pass,
            Exit::Fail,
            Exit::Invalid,
            Exit::Infra,
            Exit::Usage,
            Exit::Sigint,
            Exit::Sigterm,
        ],
    },
];

const fn table_is_well_formed() -> bool {
    let mut i = 0;
    while i < TABLE.len() {
        if TABLE[i].exit as usize != i {
            return false;
        }
        let mut j = i + 1;
        while j < TABLE.len() {
            if TABLE[j].code <= TABLE[i].code {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const fn precedence_is_permutation() -> bool {
    if PRECEDENCE.len() != TABLE.len() {
        return false;
    }
    let mut i = 0;
    while i < TABLE.len() {
        let mut seen = 0;
        let mut j = 0;
        while j < PRECEDENCE.len() {
            if PRECEDENCE[j] as usize == i {
                seen += 1;
            }
            j += 1;
        }
        if seen != 1 {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    table_is_well_formed(),
    "exit table rows must follow variant order with ascending, unique codes"
);
const _: () = assert!(
    precedence_is_permutation(),
    "the precedence list must name every exit table row exactly once"
);
// Nothing may rank below pass, so a run only passes when no other
// condition was raised.
const _: () = assert!(
    matches!(PRECEDENCE[PRECEDENCE.len() - 1], Exit::Pass),
    "pass must rank last"
);

impl Exit {
    pub fn row(self) -> &'static Row {
        &TABLE[self as usize]
    }

    /// The numeric process exit code.
    pub fn code(self) -> u8 {
        self.row().code
    }

    pub fn name(self) -> &'static str {
        self.row().name
    }

    pub fn meaning(self) -> &'static str {
        self.row().meaning
    }

    /// Whether a run that ends in this exit with no named code may end
    /// differently when re-run unchanged: host, queue and backend
    /// failures and interrupts do, a judgement of the document or page
    /// does not.
    pub fn retryable_default(self) -> bool {
        matches!(self, Exit::Infra | Exit::Sigint | Exit::Sigterm)
    }

    /// Position in [`PRECEDENCE`]; lower outranks higher.
    pub fn rank(self) -> usize {
        PRECEDENCE
            .iter()
            .position(|exit| *exit == self)
            .unwrap_or(PRECEDENCE.len())
    }
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code(), self.name())
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}
