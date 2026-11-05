//! A root-only evidence harness: per-run managed policy bound inside a
//! private mount namespace, checked against a client-cert TLS server.

mod browser;
mod install;
mod ns;
mod tls;

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;

use crate::browser::{Granted, Launched};
use crate::install::Install;

#[derive(Parser)]
#[command(
    name = "webprobe-policy-spike",
    about = "Gather per-run managed-policy evidence on the managed full browser",
    long_about = "Gather per-run managed-policy evidence on the managed full browser.\n\n\
        Runs as uid 0 only. The process first enters a private mount namespace, then \
        takes a grant from the ledger (WEBPROBE_LEDGER is honoured) and runs four legs: \
        the browser without --no-sandbox, the policy-bound page load, the same load under \
        strace to show which policy path is read, and the load with no policy bound. \
        Certificates, keys and the NSS database are generated into a scratch directory \
        that is removed afterwards. Exits 0 only when the policy-bound load presents the \
        client certificate, the unbound load is refused at TLS and teardown is clean; \
        1 when any of those does not hold; 2 when a precondition is missing."
)]
struct Cli {
    /// The browser install root (defaults like the product: the
    /// WEBPROBE_BROWSERS_HOME, XDG_DATA_HOME or HOME derived root)
    #[arg(long, value_name = "DIR")]
    install_root: Option<PathBuf>,
    /// Keep the scratch directory and print its path
    #[arg(long)]
    keep: bool,
}

/// A precondition the spike cannot run without.
const PRECONDITION: u8 = 2;

pub fn run() -> ExitCode {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        eprintln!(
            "webprobe-policy-spike: uid-0-required: running as euid {euid}; the private mount \
             namespace and the bind over the system policy path need root"
        );
        return ExitCode::from(PRECONDITION);
    }
    // First, while the process is still single-threaded: unsharing the
    // mount namespace also unshares the filesystem context, which the
    // kernel refuses once threads share it.
    if let Err(why) = ns::enter_private() {
        eprintln!("webprobe-policy-spike: namespace: {why}");
        return ExitCode::from(PRECONDITION);
    }
    let cli = Cli::parse();
    match spike(&cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("webprobe-policy-spike: {why}");
            ExitCode::from(PRECONDITION)
        }
    }
}

/// What the legs found, for the verdict.
#[derive(Default)]
struct Findings {
    green: bool,
    recorded_path: String,
    refused: bool,
    teardown: Vec<String>,
}

fn spike(cli: &Cli) -> Result<bool, String> {
    let started = Instant::now();
    tls::require_tools()?;
    let install = Install::open(cli.install_root.clone())?;
    println!("== install");
    println!("root: {}", install.root.display());
    println!("version dir: {}", install.version_dir.display());
    println!(
        "binary: {} (sha256 {} matches INSTALL_INFO)",
        install.binary.display(),
        install.binary_sha256
    );
    println!("INSTALL_INFO branding: {}", install.branding);
    println!(
        "INSTALL_INFO policy_path: {}",
        install.policy_path.display()
    );
    println!(
        "locks held: {} (shared), {} (exclusive)",
        install.inuse_lock.display(),
        install.mtls_lock.display()
    );
    println!("== namespace");
    println!("{}", ns::describe()?);

    let ledger = webprobe_lease::locate().map_err(|e| format!("ledger: {e}"))?;
    println!("ledger: {}", ledger.root().display());
    let scratch_base = std::env::temp_dir();
    let granted = Granted::take(&ledger, &scratch_base)?;
    let id = granted.grant.id().to_string();
    println!("== grant");
    println!(
        "grant id: {id} (queued {} ms, scope {})",
        granted.grant.queued_ms(),
        granted.scope_rel
    );

    let scratch = scratch_base.join(format!("webprobe-policy-spike-{id}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch)
        .map_err(|e| format!("{}: {e}", scratch.display()))?;
    let mut findings = Findings::default();
    let outcome = legs(&install, &granted, &id, &scratch, &mut findings);

    let released_at = Instant::now();
    match granted.grant.release(&mut |_| {}) {
        Ok(released) => println!(
            "== release\ngrant {id} released in {} ms (scope peak {} bytes)",
            released_at.elapsed().as_millis(),
            released
                .peak_bytes
                .map_or("unknown".to_owned(), |b| b.to_string())
        ),
        Err(e) => findings.teardown.push(format!("grant release: {e}")),
    }
    if cli.keep {
        println!("scratch kept: {}", scratch.display());
    } else if let Err(e) = fs::remove_dir_all(&scratch) {
        findings
            .teardown
            .push(format!("scratch {}: {e}", scratch.display()));
    }
    let leftovers = install.leftovers();
    println!("== teardown");
    println!("version dir now holds: {}", leftovers.join(", "));
    if leftovers.iter().any(|name| name == install::POLICY_RUNS) {
        findings
            .teardown
            .push(format!("{} was left behind", install::POLICY_RUNS));
    }
    if let Err(why) = outcome {
        findings.teardown.push(why);
    }
    println!("== verdict");
    println!(
        "(a1) policy at the INSTALL_INFO path: {}",
        findings.recorded_path
    );
    println!(
        "(a2) policy at the observed read path: {}",
        if findings.green { "GREEN" } else { "RED" }
    );
    println!(
        "(b) no-policy control: {}",
        if findings.refused {
            "REFUSED at TLS (as required)"
        } else {
            "NOT refused"
        }
    );
    if findings.teardown.is_empty() {
        println!("teardown: clean");
    } else {
        println!("teardown: {}", findings.teardown.join("; "));
    }
    println!("total: {} ms", started.elapsed().as_millis());
    Ok(findings.green && findings.refused && findings.teardown.is_empty())
}

/// The four legs, between the bind and its removal. The per-run
/// policy directory is removed on every way out of here.
fn legs(
    install: &Install,
    granted: &Granted<'_>,
    id: &str,
    scratch: &Path,
    findings: &mut Findings,
) -> Result<(), String> {
    let material = tls::Material::generate(scratch)?;
    println!("== material (generated at run time into scratch, never kept)");
    println!("{}", material.describe());
    let policy = install::PolicyRun::create(install, id)?;
    println!("per-run policy dir: {}", policy.managed.display());
    let result = bound_legs(install, granted, scratch, &material, &policy, findings);
    println!(
        "this namespace, all binds gone: {}",
        ns::mount_lines(&install.policy_path, "self")?
    );
    let removed = policy.remove();
    result?;
    removed
}

/// The legs that run while the per-run policy stands bound: the
/// sandbox posture, the policy-bound load at the recorded path, and the
/// strace leg that observes which path the build reads. Returns the
/// managed read path strace observed.
#[allow(clippy::too_many_arguments)]
fn recorded_legs(
    install: &Install,
    granted: &Granted<'_>,
    scratch: &Path,
    material: &tls::Material,
    policy: &install::PolicyRun,
    findings: &mut Findings,
) -> Result<Option<String>, String> {
    let recorded = install.policy_path.clone();
    let leg = Leg::new("c-sandbox", scratch, material)?;
    leg.write_policy(policy)?;
    let launched = leg.load(install, granted, false, None)?;
    leg.print(&launched)?;
    println!(
        "(c) without --no-sandbox under uid 0: {}",
        if launched.presented() {
            "the page loaded; --no-sandbox is NOT required"
        } else if launched.stderr_has("Running as root without --no-sandbox is not supported") {
            "REQUIRED: the browser refuses to start as root without --no-sandbox"
        } else {
            "the page did not load; see the literal stderr above"
        }
    );
    leg.finish()?;

    let leg = Leg::new("a1-recorded-path", scratch, material)?;
    leg.write_policy(policy)?;
    let launched = leg.load(install, granted, true, None)?;
    let log = leg.print(&launched)?;
    findings.recorded_path = verdict(&launched, &log);
    println!(
        "(a1) policy bound at the recorded {}: {}",
        recorded.display(),
        findings.recorded_path
    );
    leg.finish()?;

    let leg = Leg::new("d-read-path", scratch, material)?;
    leg.write_policy(policy)?;
    let trace = scratch.join("d-read-path.strace");
    let launched = leg.load(install, granted, true, Some(&trace))?;
    leg.print(&launched)?;
    let (paths, managed) = browser::policy_paths(&trace)?;
    println!("(d) policy paths the browser touched (strace -f, unique):");
    for line in paths {
        println!("  {line}");
    }
    println!(
        "(d) managed policy read path: {} (INSTALL_INFO records {})",
        managed.as_deref().unwrap_or("none observed"),
        recorded.display()
    );
    leg.finish()?;
    Ok(managed)
}

fn bound_legs(
    install: &Install,
    granted: &Granted<'_>,
    scratch: &Path,
    material: &tls::Material,
    policy: &install::PolicyRun,
    findings: &mut Findings,
) -> Result<(), String> {
    // Bind 1: the per-run dir over the path INSTALL_INFO records. A
    // recorded path the host does not carry (the corrected CfT read
    // path) is bound through the same shadow tree the read-path leg
    // uses, so nothing under /etc is created.
    let recorded = install.policy_path.clone();
    let read_path = if recorded.is_dir() {
        bound(&policy.managed, &recorded, || {
            recorded_legs(install, granted, scratch, material, policy, &mut *findings)
        })?
    } else {
        let (over, tree) = policy.shadow(&recorded)?;
        let inner = recorded.clone();
        let moved = &mut *findings;
        bound(&tree, &over, move || {
            bound(&policy.managed, &inner, || {
                recorded_legs(install, granted, scratch, material, policy, &mut *moved)
            })
        })?
    };

    // When the install records the path the build reads (the corrected
    // CfT record), bind 1 already proved the policy-selected
    // certificate and bind 2 has no second path to bind.
    if read_path.is_none() || read_path.as_deref() == Some(recorded.to_str().unwrap_or("")) {
        findings.green = findings.recorded_path.starts_with("GREEN");
    }

    // Bind 2: the path the build was seen to read. It does not exist on
    // the host, so a per-run tree carrying it is bound over its nearest
    // existing ancestor, inside this namespace only.
    if let Some(read_path) = read_path.clone().map(PathBuf::from)
        && read_path != recorded
    {
        let (over, tree) = policy.shadow(&read_path)?;
        println!(
            "== shadow tree {} for {}",
            tree.display(),
            read_path.display()
        );
        bound(&tree, &over, || {
            bound(&policy.managed, &read_path, || {
                println!("{}: {}", read_path.display(), ns::listing(&read_path));
                let leg = Leg::new("a2-read-path", scratch, material)?;
                leg.write_policy(policy)?;
                println!("{}: {}", read_path.display(), ns::listing(&read_path));
                let launched = leg.load(install, granted, true, None)?;
                let log = leg.print(&launched)?;
                let seen = verdict(&launched, &log);
                findings.green = seen.starts_with("GREEN");
                println!(
                    "(a2) policy bound at the read path {}: {seen}",
                    read_path.display()
                );
                leg.finish()
            })
        })?;
    }

    // (b) The negative control: same NSS database, no policy anywhere.
    println!(
        "== leg b: no bind in this namespace: {}",
        ns::mount_lines(&recorded, "self")?
    );
    let leg = Leg::new("b-no-policy", scratch, material)?;
    let launched = leg.load(install, granted, true, None)?;
    let log = leg.print(&launched)?;
    findings.refused = !launched.presented() && tls::refusal(&log).is_some();
    println!(
        "(b) no policy: {}",
        tls::refusal(&log).unwrap_or("NOT refused: see the literal server log above")
    );
    leg.finish()?;
    Ok(())
}

/// Binds `source` over `target` for the length of `body`, printing the
/// mount table on both sides, and always unbinds.
fn bound<T>(
    source: &Path,
    target: &Path,
    body: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    ns::bind(source, target)?;
    println!("== bind");
    println!("mount --bind {} {}", source.display(), target.display());
    println!("this namespace: {}", ns::mount_lines(target, "self")?);
    println!("host (pid 1) namespace: {}", ns::mount_lines(target, "1")?);
    let result = body();
    let unbound = ns::unbind(target);
    println!("== unbind");
    println!(
        "umount {}: {}",
        target.display(),
        unbound
            .as_ref()
            .map_or_else(Clone::clone, |()| "ok".to_owned())
    );
    println!("this namespace after: {}", ns::mount_lines(target, "self")?);
    let value = result?;
    unbound?;
    Ok(value)
}

fn verdict(launched: &Launched, log: &str) -> String {
    if launched.presented() && tls::presented(log) {
        "GREEN: the client certificate was selected by policy and presented".to_owned()
    } else {
        format!(
            "RED: {}",
            tls::refusal(log).unwrap_or("no handshake reached the server")
        )
    }
}

/// One page load against its own server and port.
struct Leg<'m> {
    name: &'static str,
    scratch: PathBuf,
    material: &'m tls::Material,
    server: tls::Server,
}

impl<'m> Leg<'m> {
    fn new(
        name: &'static str,
        scratch: &Path,
        material: &'m tls::Material,
    ) -> Result<Self, String> {
        let server = tls::Server::start(material, &scratch.join(format!("{name}.server.log")))?;
        println!("== leg {name}");
        println!("server: {}", server.command);
        Ok(Self {
            name,
            scratch: scratch.to_path_buf(),
            material,
            server,
        })
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.server.port)
    }

    fn write_policy(&self, policy: &install::PolicyRun) -> Result<(), String> {
        let text = policy.write(&self.origin())?;
        println!("policy {}: {text}", policy.file().display());
        Ok(())
    }

    fn load(
        &self,
        install: &Install,
        granted: &Granted<'_>,
        no_sandbox: bool,
        trace: Option<&Path>,
    ) -> Result<Launched, String> {
        let profile = self.scratch.join(format!("{}.profile", self.name));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&profile)
            .map_err(|e| format!("{}: {e}", profile.display()))?;
        browser::load(
            granted,
            &install.binary,
            &self.material.home,
            &profile,
            &format!("{}/", self.origin()),
            no_sandbox,
            trace,
        )
    }

    /// Prints the launch and the server log literally; returns the log.
    fn print(&self, launched: &Launched) -> Result<String, String> {
        println!("{}", launched.describe());
        let log = self.server.log()?;
        println!("server log:\n{}", indent(&log));
        Ok(log)
    }

    fn finish(self) -> Result<(), String> {
        self.server.stop()
    }
}

fn indent(text: &str) -> String {
    let lines: Vec<String> = text.lines().map(|l| format!("  | {l}")).collect();
    if lines.is_empty() {
        "  | (empty)".to_owned()
    } else {
        lines.join("\n")
    }
}
