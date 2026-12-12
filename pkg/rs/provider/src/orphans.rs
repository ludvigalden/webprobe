//! What a step does about the processes its program leaves behind. A
//! source that answers and exits may leave children: one holding its
//! output, one it put in a session of its own. The group signal reaches
//! the first and not the second, and the run's own teardown ends it only
//! when a session closes or the run ends. So the step is given a hold of
//! its own: this process is made the adopter of every orphan below it
//! (Linux: the child subreaper), and a process whose parent in the
//! step's tree has died is then this process's child, whatever session
//! it put itself in. The step ends what appeared that way, and is told
//! how many of them still held the step's output open: what the program
//! printed was cut with those, and is not its whole answer.
//!
//! The hold is Linux only. Without it the step ends its source's group
//! and no more, and says so in its record.

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long a leftover is given to end once it is told, before it is
/// killed: it has had the whole step, and the step's end waits on it.
pub const RETIRE_GRACE: Duration = Duration::from_millis(500);

/// How long ending what the step left may take in all, whatever the
/// tree: past it what is still alive is counted and named, not waited
/// for.
pub const SETTLE: Duration = Duration::from_secs(3);

/// How often a leftover is asked whether it has ended.
const POLL: Duration = Duration::from_millis(20);

/// Whether this process holds what a step's tree orphans.
static HELD: AtomicBool = AtomicBool::new(false);

/// Make this process the adopter of every orphan below it, so a step
/// can end what its program left. Called once, before any child starts.
/// A failure is not fatal to the run: the step then ends its source's
/// group alone and its record says that a process outside the group is
/// out of its reach.
pub fn adopt() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl reads five plain integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
            return Err(format!(
                "the child subreaper could not be set: {}",
                io::Error::last_os_error()
            ));
        }
        HELD.store(true, Ordering::SeqCst);
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(
            "this platform has no child subreaper: an orphan goes to init, not to the step"
                .to_owned(),
        )
    }
}

/// Whether [`adopt`] succeeded in this process.
pub fn held() -> bool {
    HELD.load(Ordering::SeqCst)
}

/// One live process as `/proc` shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Proc {
    pid: i32,
    parent: i32,
    group: i32,
    zombie: bool,
}

/// One `/proc/<pid>/stat` read into its fields; `None` when the process
/// is gone or its line cannot be read.
fn proc_of(pid: i32) -> Option<Proc> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may hold spaces and parentheses; the fields
    // after its closing parenthesis are fixed.
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?;
    Some(Proc {
        pid,
        parent: fields.next().and_then(|field| field.parse().ok())?,
        group: fields.next().and_then(|field| field.parse().ok())?,
        zombie: state.starts_with('Z'),
    })
}

/// Every process `/proc` shows; `None` where there is no `/proc`.
fn table() -> Option<Vec<Proc>> {
    let entries = std::fs::read_dir("/proc").ok()?;
    Some(
        entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
            .filter_map(proc_of)
            .collect(),
    )
}

/// Whether `pid` is a live process: a zombie is not one.
fn alive(pid: i32) -> bool {
    proc_of(pid).is_some_and(|proc| !proc.zombie)
}

/// What ending what the step left came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    /// The processes the step ended when it ended: what the source left
    /// in its group and outside it. The source itself is not counted.
    pub ended: usize,
    /// The processes still alive when the step ended. Zero unless one
    /// would not die.
    pub left: usize,
    /// Whether this process holds what the step's tree orphans. Without
    /// it a process the source put in another session is out of reach.
    pub held: bool,
    /// The processes the step ended that held the step's output open
    /// when it ended them, or could not be shown not to (see
    /// [`Watch::retire`]): with the last of them gone the output can
    /// grow no more, so what was printed by then is all the answer
    /// there is.
    pub holders: usize,
}

impl Left {
    /// Nothing was left, on a process that holds orphans.
    pub const NONE: Left = Left {
        ended: 0,
        left: 0,
        held: true,
        holders: 0,
    };
}

/// What stood before the step started, so what the step's tree left
/// behind can be told from anything else: a process the step orphaned
/// did not exist when the step began, and is this process's child now.
pub struct Watch {
    /// Every process id that existed, or `None` where there is no
    /// `/proc`.
    known: Option<BTreeSet<i32>>,
    held: bool,
}

impl Watch {
    /// Open before the step's program starts.
    pub fn open() -> Self {
        Self {
            known: table().map(|table| table.iter().map(|proc| proc.pid).collect()),
            held: held(),
        }
    }

    /// Whether this process can see a process the step's tree orphaned.
    pub fn holds(&self) -> bool {
        self.held && self.known.is_some()
    }

    /// End what the step's tree left: the members of `group` and, where
    /// this process holds orphans, every process that did not exist when
    /// the watch opened, is this process's child now and is not the
    /// source. Each is told to end, given `grace`, then killed; what is
    /// killed and is this process's child is reaped, so nothing stays as
    /// a zombie. A process whose parent dies here is orphaned in turn, so
    /// the table is read again until nothing of the step's is left or
    /// [`SETTLE`] has passed.
    ///
    /// `output` is the pipe the step's program wrote its answer to, as
    /// `/proc` names it: a target holding that pipe's write end when it
    /// is ended is counted in [`Left::holders`], since what the program
    /// printed was cut with it. With no pipe named, or none readable,
    /// every target is counted: what cannot be read is not known to be
    /// closed, so an answer it may still grow is never called whole.
    pub fn retire(&self, group: i32, grace: Duration, output: Option<u64>) -> Left {
        let started = Instant::now();
        let me = std::process::id() as i32;
        let mut ended: BTreeSet<i32> = BTreeSet::new();
        let mut holders: BTreeSet<i32> = BTreeSet::new();
        let mut left = Left::NONE;
        if !self.holds() {
            left.held = false;
        }
        while let Some(table) = table() {
            let mine = |proc: &Proc| {
                self.held
                    && proc.parent == me
                    && self
                        .known
                        .as_ref()
                        .is_some_and(|known| !known.contains(&proc.pid))
            };
            // A zombie this process now owns is ended already: it is
            // taken only to be reaped.
            let targets: Vec<i32> = table
                .iter()
                .filter(|proc| proc.pid != group && !ended.contains(&proc.pid))
                .filter(|proc| (proc.group == group && !proc.zombie) || mine(proc))
                .map(|proc| proc.pid)
                .collect();
            if targets.is_empty() {
                break;
            }
            for pid in &targets {
                // A pipe that cannot be named is held by every target:
                // what cannot be read is not known to be closed.
                if output.is_none_or(|pipe| holds_output(*pid, pipe)) {
                    holders.insert(*pid);
                }
                signal(*pid, libc::SIGTERM);
                ended.insert(*pid);
            }
            let until = Instant::now() + grace;
            while Instant::now() < until && targets.iter().any(|pid| alive(*pid)) {
                std::thread::sleep(POLL);
            }
            for pid in &targets {
                if alive(*pid) {
                    signal(*pid, libc::SIGKILL);
                }
            }
            for pid in &targets {
                reap(*pid, Instant::now() + RETIRE_GRACE);
            }
            if started.elapsed() >= SETTLE {
                break;
            }
        }
        left.ended = ended.len();
        left.holders = holders.len();
        if self.holds() {
            left.left = ended.iter().filter(|pid| alive(**pid)).count();
        }
        left
    }
}

/// Whether `pid` holds the write end of the pipe `inode` names: a
/// descriptor of its own that `/proc` shows as `pipe:[inode]`, opened
/// for writing. Read while the process is alive, before it is told to
/// end. What cannot be read is held: a process whose descriptors are not
/// readable is taken to hold the output, so an answer it may still grow
/// is never called whole.
fn holds_output(pid: i32, inode: u64) -> bool {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return true;
    };
    for entry in entries {
        // A descriptor that cannot be listed or read may be the output's.
        let Ok(entry) = entry else {
            return true;
        };
        let Ok(target) = std::fs::read_link(entry.path()) else {
            return true;
        };
        if target.to_string_lossy() != format!("pipe:[{inode}]") {
            continue;
        }
        let info = format!("/proc/{pid}/fdinfo/{}", entry.file_name().to_string_lossy());
        let Ok(info) = std::fs::read_to_string(info) else {
            return true;
        };
        // The first line is `flags:` and the file's access mode in
        // octal: a write end is opened for writing, a read end is not.
        return info
            .lines()
            .next()
            .and_then(|line| line.split_once("flags:"))
            .and_then(|(_, flags)| u32::from_str_radix(flags.trim(), 8).ok())
            .is_none_or(|flags| flags & 0o3 != 0);
    }
    false
}

/// Send `signal` to `pid`; a process already gone is not an error.
fn signal(pid: i32, signal: libc::c_int) {
    // SAFETY: a plain process id and a plain signal number.
    unsafe {
        libc::kill(pid, signal);
    }
}

/// Reap `pid` if it is this process's child and has ended, waiting up to
/// `until` for the kill to take. A process that is not this process's
/// child, or that stays alive, is left alone.
fn reap(pid: i32, until: Instant) {
    let mut status = 0;
    // SAFETY: a writable status word and a plain flag.
    let mut done = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    while done == 0 && Instant::now() < until {
        std::thread::sleep(POLL);
        // SAFETY: as above.
        done = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    }
}
