//! The install's version probe: the extracted binary runs once, as a
//! webprobe-spawned process, only through the lease's launch under a
//! grant with its class reservation.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use webprobe_lease::{Class, LearnKey, LeaseRequest, Probes, Program, Request, Source, Stream};
use webprobe_report::{Code, Emitter, Event};

use crate::Failure;
use crate::interrupt::{self, Shared};
use crate::lease::{self, Sampler, Slot};
use crate::manifest::{Entry, Kind};

/// What a version probe checks a binary against, and which verb leases
/// for it.
pub(crate) struct Target<'a> {
    pub(crate) kind: Kind,
    pub(crate) version: &'a str,
    /// The pinned artifact sha256: the learned-peaks key.
    pub(crate) sha256: &'a str,
    pub(crate) label: String,
    pub(crate) verb: &'static str,
}

impl<'a> Target<'a> {
    /// An install's probe of the build `entry` pins.
    pub(crate) fn installing(entry: &'a Entry) -> Self {
        Self {
            kind: entry.kind(),
            version: entry.version(),
            sha256: entry.sha256(),
            label: entry.label(),
            verb: "browsers install",
        }
    }
}

/// How long the probe may take before it is killed and refused.
const PROBE_TIMEOUT_MS: u64 = 30_000;
const PROBE_POLL_MS: u64 = 50;

/// The arguments the version probe passes the binary, per kind.
fn probe_arguments(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Lightpanda => &["version"],
        Kind::Webkit => &["--headless", "--version"],
        _ => &["--version"],
    }
}
/// A version line is short; anything longer is not one.
const OUTPUT_MAX_BYTES: u64 = 4096;
/// The grant covers only the probe.
const GRANT_MAX_MS: u64 = 120_000;

pub(crate) struct Probed {
    pub(crate) output: String,
    pub(crate) grant: String,
}

/// Lease, launch `binary`'s version form under the grant, release, and
/// check that the output names exactly the pinned version. A lease
/// failure keeps its own code; a probe that fails or says anything else
/// is `browser-install-unverifiable`.
pub(crate) fn version<O: std::io::Write, E: std::io::Write>(
    entry: &Target<'_>,
    binary: &Path,
    staging: &Path,
    shared: &Shared,
    emitter: &mut Emitter<O, E>,
) -> Result<Probed, Failure> {
    let class = match entry.kind {
        Kind::Lightpanda => Class::Light,
        _ => Class::Full,
    };
    let grant = granted(entry, class, staging, shared, emitter);
    let ran = grant.and_then(|grant| {
        let home = staging.join("home");
        crate::browsers::root::make_dirs(&home)?;
        let mut program = Program::new(binary);
        // The webkit launcher needs --headless to select the WPE build,
        // the only one whose version form runs without a display; the
        // recorded fact is its own `WPE WebKit <version>` line.
        for argument in probe_arguments(entry.kind) {
            program = program.arg(argument);
        }
        let program = program
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .stdin(Stream::Null)
            .stdout(Stream::Piped)
            .stderr(Stream::Piped);
        run_probe(program, shared).map(|output| (grant, output))
    });
    // Released on every path before the result is judged, so the
    // grant never outlives the probe.
    // A failed release is the run's fault; its message reaches the
    // caller through the returned failure.
    let fault = {
        let mut run = interrupt::lock(shared);
        drop(lease::release_lease(&mut run));
        run.fault.take()
    };
    flush(shared, emitter);
    let (grant, output) = ran?;
    if let Some(fault) = fault {
        return Err(fault);
    }
    let expected_prefix = match entry.kind {
        Kind::Chromium | Kind::HeadlessShell => Some("Google Chrome for Testing "),
        Kind::Firefox => Some("Mozilla Firefox "),
        Kind::Webkit => Some("WPE WebKit "),
        Kind::Lightpanda => None,
    };
    let line = output.trim();
    let named = line.split_whitespace().any(|token| token == entry.version);
    let branded = expected_prefix.is_none_or(|prefix| line.starts_with(prefix));
    if line.lines().count() != 1 || !named || !branded {
        return Err(unverifiable(format!(
            "`{} {}` printed {line:?}, which does not name {}",
            binary.display(),
            probe_arguments(entry.kind).join(" "),
            entry.label
        )));
    }
    Ok(Probed {
        output: line.to_owned(),
        grant,
    })
}

/// Request a grant with the class reservation and attach its scope; the
/// grant sits in the run's slot, so a signal or panic releases it.
fn granted<O: std::io::Write, E: std::io::Write>(
    entry: &Target<'_>,
    class: Class,
    staging: &Path,
    shared: &Shared,
    emitter: &mut Emitter<O, E>,
) -> Result<String, Failure> {
    // A leasing verb mints from the ledger, the same minter a grant
    // claims from.
    let ledger = lease::ledger().map_err(lease::lease_failure)?;
    let id = ledger.mint().map_err(lease::lease_failure)?;
    let source = Source::host();
    let parent = ledger.parent_slice(&source).map_err(lease::lease_failure)?;
    let key = LearnKey::new(entry.sha256, class)
        .ok_or_else(|| Failure::infra("browsers: the pin is not a learn key".to_owned()))?;
    let request =
        Request::new(class.default_mem_mib(), class.default_millicores()).ok_or_else(|| {
            Failure::infra("browsers: the reservation is not representable".to_owned())
        })?;
    let artifact = staging.to_string_lossy().into_owned();
    let request = LeaseRequest::new(id, class, request, entry.verb, artifact)
        .with_purpose(entry.label.clone())
        .with_max_duration_ms(GRANT_MAX_MS);
    let probes = Probes::new(source, parent.cpu_stat());
    let requested_at = webprobe_lease::now_ms().map_err(lease::lease_failure)?;
    {
        let mut run = interrupt::lock(shared);
        let mut progress = Vec::new();
        let outcome = ledger.request(request, probes, requested_at, &mut |p| {
            progress.push(p.clone());
        });
        crate::run::settle(&mut run, outcome, progress, &key, requested_at)?;
    }
    loop {
        let delay = {
            let mut run = interrupt::lock(shared);
            let at = webprobe_lease::now_ms().map_err(lease::lease_failure)?;
            match &mut run.lease {
                Slot::Queued(ticket) => ticket.next_delay_ms(at),
                _ => break,
            }
        };
        flush(shared, emitter);
        std::thread::sleep(Duration::from_millis(delay));
        let mut run = interrupt::lock(shared);
        let Slot::Queued(ticket) = std::mem::replace(&mut run.lease, Slot::None) else {
            break;
        };
        let at = webprobe_lease::now_ms().map_err(lease::lease_failure)?;
        let mut progress = Vec::new();
        let outcome = (*ticket).round(at, &mut |p| progress.push(p.clone()));
        crate::run::settle(&mut run, outcome, progress, &key, requested_at)?;
    }
    let mut run = interrupt::lock(shared);
    let Slot::Granted(holding) = &mut run.lease else {
        return Err(Failure::infra(
            "browsers: the grant left the slot".to_owned(),
        ));
    };
    holding
        .grant
        .attach_scope(&parent)
        .map_err(lease::lease_failure)?;
    let id = holding.grant.id().to_string();
    lease::sample(&mut run);
    drop(run);
    flush(shared, emitter);
    Ok(id)
}

/// Launch under the held grant and wait, bounded, with the held-grant
/// sampler running.
fn run_probe(program: Program, shared: &Shared) -> Result<String, Failure> {
    let mut child = {
        let run = interrupt::lock(shared);
        let Slot::Granted(holding) = &run.lease else {
            return Err(Failure::infra(
                "browsers: no grant is held for the probe".to_owned(),
            ));
        };
        webprobe_lease::launch(&holding.grant, program).map_err(lease::lease_failure)?
    };
    // Drained beside the wait so a chatty probe never blocks on a full
    // pipe; its last line names why a probe that failed did.
    let stderr = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut stderr = stderr;
            let _ = (&mut stderr).take(OUTPUT_MAX_BYTES).read_to_end(&mut kept);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            kept
        })
    });
    let sampler = Sampler::start(shared)?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if started.elapsed() >= Duration::from_millis(PROBE_TIMEOUT_MS) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(unverifiable(format!(
                    "the version probe did not finish within {PROBE_TIMEOUT_MS} ms"
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(PROBE_POLL_MS)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(unverifiable(format!(
                    "waiting for the version probe: {error}"
                )));
            }
        }
    };
    let stopped = sampler.stop();
    let fault = interrupt::lock(shared).fault.take();
    stopped?;
    if let Some(fault) = fault {
        return Err(fault);
    }
    let status = status?;
    let mut output = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(OUTPUT_MAX_BYTES + 1)
            .read_to_end(&mut output)
            .map_err(|error| unverifiable(format!("reading the version probe: {error}")))?;
    }
    if !status.success() {
        let said = stderr
            .and_then(|reader| reader.join().ok())
            .map(|kept| last_line(&kept))
            .unwrap_or_default();
        return Err(unverifiable(if said.is_empty() {
            format!("the version probe exited with {status}")
        } else {
            format!("the version probe exited with {status}: {said}")
        }));
    }
    if output.len() as u64 > OUTPUT_MAX_BYTES {
        return Err(unverifiable(format!(
            "the version probe printed more than {OUTPUT_MAX_BYTES} bytes"
        )));
    }
    String::from_utf8(output)
        .map_err(|_| unverifiable("the version probe printed invalid UTF-8".to_owned()))
}

/// Write the lease events recorded so far, outside the run lock: a
/// blocked terminal never holds the lock a signal needs.
fn flush<O: std::io::Write, E: std::io::Write>(shared: &Shared, emitter: &mut Emitter<O, E>) {
    let pending: Vec<Event> = std::mem::take(&mut interrupt::lock(shared).pending);
    let mut delivered = true;
    for event in pending {
        delivered &= emitter.emit(event).is_ok();
    }
    if !delivered {
        lease::fault(
            &mut interrupt::lock(shared),
            Failure::infra("output: an event never reached the terminal".to_owned()),
        );
    }
}

fn unverifiable(why: String) -> Failure {
    Failure::coded(Code::BrowserInstallUnverifiable, why)
}

/// The last non-empty line of a probe's stderr, at most 300 characters:
/// the loader's or the browser's own reason (a missing shared library).
fn last_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map(|line| line.chars().take(300).collect())
        .unwrap_or_default()
}
