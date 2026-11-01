//! The webprobe binary re-executed as a `serve` child: the parent-side
//! arguments it parses, and the server loop it runs.

use std::path::PathBuf;

use clap::Parser;

/// The serve child's command line, parsed from `__serve` onward.
#[derive(Parser)]
#[command(
    name = "__serve",
    about = "Serve a static root on the loopback port the derivation named"
)]
pub(crate) struct Args {
    /// The served root
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    /// The port to hold on both loopbacks
    #[arg(long, value_name = "PORT")]
    port: u16,
    /// A `Content-Security-Policy` every response carries
    #[arg(long, value_name = "POLICY")]
    csp: Option<String>,
}

/// Serve until stopped; the server answers the port on either loopback,
/// so the origin the run binds holds without a host-table entry. The
/// exit never reaches a caller's verdict: the parent reads the child's
/// status, not its meaning.
pub(crate) fn main() -> crate::Exit {
    // The first word after the binary is `__serve` itself; clap takes
    // it as the program name, the flags follow.
    let args = Args::parse_from(std::env::args_os().skip(1));
    match webprobe_ext::serve::server::run(&args.dir, args.port, args.csp.as_deref()) {
        0 => crate::Exit::Pass,
        _ => crate::Exit::Infra,
    }
}
