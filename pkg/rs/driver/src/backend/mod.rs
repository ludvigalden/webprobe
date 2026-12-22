//! Both browser backends: their argv, their readiness, and the spawn
//! program they share. One backend per class, nothing negotiated.

pub(crate) mod chromium;
pub(crate) mod firefox;
pub(crate) mod lightpanda;
pub(crate) mod webkit;

use std::path::{Path, PathBuf};
use std::process::Child;

use webprobe_lease::{Class, Program, Stream};

/// How the browser's CDP endpoint is learned.
pub(crate) enum Readiness {
    /// Chromium: the port file appears in the user-data-dir once the
    /// debug server binds.
    PortFile(PathBuf),
    /// Lightpanda: the port was picked before the launch, and the first
    /// websocket connection is the readiness check.
    FixedPort(u16),
}

/// A browser process the grant's scope placed, with its witness. The
/// child is the caller's to stop: [`super::launch`] kills it on every
/// failed connect, and the driver owns it once one succeeds.
pub struct Spawned {
    pub(crate) child: Child,
    /// The argv as launched, recorded in the run record.
    pub argv: Vec<String>,
    /// The browser's main pid.
    pub pid: u32,
    /// The unified-hierarchy cgroup the child was witnessed in.
    pub cgroup: String,
    pub(crate) readiness: Readiness,
    /// Whether a refused connect is retried until the readiness cap
    /// (the light backend starts slower than it listens).
    pub(crate) retry: bool,
    /// The chromium sandbox posture, declared in the run record.
    pub sandbox: Option<&'static str>,
    /// The websocket endpoint, once the connect learned it.
    pub(crate) url: String,
    pub(crate) class: Class,
}

/// The child program a backend runs: an empty environment, a minimal
/// PATH, the staged HOME, file names in UTF-8, and its standard output and error both onto
/// `output` when the caller keeps the browser's log (one file, written
/// by the child directly, so no pipe can fill and stall it), else
/// nowhere.
pub(crate) fn program(
    binary: &Path,
    home: &Path,
    argv: &[String],
    output: Option<&std::fs::File>,
) -> Program {
    let mut program = Program::new(binary)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        // A file name beyond ASCII is lost in the C locale: an upload
        // attaches nothing and a download is named `download`.
        .env("LC_CTYPE", "C.UTF-8")
        .stdin(Stream::Null)
        .stdout(Stream::Null)
        .stderr(Stream::Null);
    if let Some(file) = output {
        program = program.stdout_file(file).stderr_file(file);
    }
    for arg in argv {
        program = program.arg(arg.as_str());
    }
    program
}
