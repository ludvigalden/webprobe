//! The grant and the browser launches under it. Every browser process
//! starts through the lease crate's one launch, inside the grant's
//! scope, and its cgroup is checked before it is reaped.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

use webprobe_lease::{
    Class, Grant, LeaseRequest, Ledger, Outcome, Probes, Program, Request, Source, Stream,
};

use crate::tls::{CLIENT_CN, STRACE};

const LOAD_TIMEOUT_MS: u64 = 20_000;
const OUTPUT_MAX_BYTES: u64 = 1 << 20;
const GRANT_MAX_MS: u64 = 600_000;

pub(crate) struct Granted<'l> {
    pub(crate) grant: Grant<'l>,
    pub(crate) scope_rel: String,
}

impl<'l> Granted<'l> {
    /// A full-class grant at the class reservation, waited for in the
    /// queue like any run, with its scope attached.
    pub(crate) fn take(ledger: &'l Ledger, scratch: &Path) -> Result<Self, String> {
        let source = Source::host();
        let parent = ledger.parent_slice(&source).map_err(|e| e.to_string())?;
        let id = ledger.mint().map_err(|e| e.to_string())?;
        let class = Class::Full;
        let request = Request::new(class.default_mem_mib(), class.default_millicores())
            .ok_or("the class reservation is not representable")?;
        let request = LeaseRequest::new(
            id,
            class,
            request,
            "policy spike",
            scratch.to_string_lossy().into_owned(),
        )
        .with_max_duration_ms(GRANT_MAX_MS);
        let probes = Probes::new(source, parent.cpu_stat());
        let now = webprobe_lease::now_ms().map_err(|e| e.to_string())?;
        let mut sink = |_: &webprobe_lease::Progress| {};
        let outcome = match ledger.request(request, probes, now, &mut sink) {
            Outcome::Queued(ticket) => ticket.wait(&mut sink),
            other => other,
        };
        let mut grant = match outcome {
            Outcome::Granted(grant) => grant,
            other => return Err(format!("the lease request ended {}", other.kind())),
        };
        let scope_rel = grant
            .attach_scope(&parent)
            .map_err(|e| e.to_string())?
            .rel()
            .to_owned();
        Ok(Self { grant, scope_rel })
    }
}

/// One headless page load and what it left.
pub(crate) struct Launched {
    argv: Vec<String>,
    pid: u32,
    cgroup: String,
    status: Option<i32>,
    timed_out: bool,
    elapsed_ms: u128,
    dom: String,
    stderr: String,
}

impl Launched {
    /// The s_server status page echoes the verified client certificate.
    pub(crate) fn presented(&self) -> bool {
        self.dom.contains(&format!("CN={CLIENT_CN}"))
            || self.dom.contains(&format!("CN = {CLIENT_CN}"))
    }

    pub(crate) fn stderr_has(&self, needle: &str) -> bool {
        self.stderr.contains(needle)
    }

    pub(crate) fn describe(&self) -> String {
        let dom: Vec<&str> = self.dom.lines().collect();
        let shown = if dom.len() > 40 {
            format!(
                "{}\n  ... ({} more lines)",
                dom[..40].join("\n"),
                dom.len() - 40
            )
        } else {
            dom.join("\n")
        };
        let stderr: Vec<&str> = self.stderr.lines().collect();
        let tail = stderr[stderr.len().saturating_sub(25)..].join("\n");
        format!(
            "argv: {}\npid {} cgroup {} (equals the grant scope)\nexit: {} stalled past {LOAD_TIMEOUT_MS} ms: {} \
             elapsed: {} ms\nclient certificate on the page: {}\ndump-dom ({} lines):\n{shown}\n\
             stderr (last {} of {} lines):\n{tail}",
            self.argv.join(" "),
            self.pid,
            self.cgroup,
            self.status.map_or("signal".to_owned(), |c| c.to_string()),
            self.timed_out,
            self.elapsed_ms,
            self.presented(),
            dom.len(),
            stderr.len().min(25),
            stderr.len()
        )
    }
}

pub(crate) fn load(
    granted: &Granted<'_>,
    binary: &Path,
    home: &Path,
    profile: &Path,
    url: &str,
    no_sandbox: bool,
    trace: Option<&Path>,
) -> Result<Launched, String> {
    let mut argv: Vec<String> = vec![
        binary.to_string_lossy().into_owned(),
        "--headless=new".to_owned(),
        format!("--user-data-dir={}", profile.display()),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-gpu".to_owned(),
        "--enable-logging=stderr".to_owned(),
        "--v=0".to_owned(),
    ];
    if no_sandbox {
        argv.push("--no-sandbox".to_owned());
    }
    argv.push("--dump-dom".to_owned());
    argv.push(url.to_owned());
    if let Some(trace) = trace {
        let mut traced = vec![
            STRACE.to_owned(),
            "-f".to_owned(),
            "-qq".to_owned(),
            "-e".to_owned(),
            "trace=openat,newfstatat,statx,inotify_add_watch,readlinkat".to_owned(),
            "-o".to_owned(),
            trace.to_string_lossy().into_owned(),
        ];
        traced.extend(argv);
        argv = traced;
    }
    let stderr_path = profile.with_extension("stderr");
    let program = Program::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .stdin(Stream::Null)
        .stdout(Stream::Piped)
        .stderr(Stream::Piped);
    let scope = granted.scope_rel.clone();
    let started = Instant::now();
    let mut child =
        webprobe_lease::launch(&granted.grant, program).map_err(|e| format!("launch: {e}"))?;
    let pid = child.id();
    let cgroup = match read_cgroup(pid) {
        Ok(cgroup) if cgroup == scope => cgroup,
        Ok(cgroup) => {
            reap(&mut child);
            return Err(format!(
                "child {pid} runs in {cgroup}, not the grant scope {scope}"
            ));
        }
        Err(why) => {
            reap(&mut child);
            return Err(why);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let readers = (
        std::thread::spawn(move || drain(stdout)),
        std::thread::spawn(move || drain(stderr)),
    );
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() > Duration::from_millis(LOAD_TIMEOUT_MS) => {
                timed_out = true;
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("waiting for the browser: {e}")),
        }
    };
    let elapsed_ms = started.elapsed().as_millis();
    // Every process the load started, however it ended, goes with the
    // scope: a stalled browser outlives a kill of its direct child.
    let cleared = granted
        .grant
        .scope()
        .ok_or("the grant lost its scope")?
        .terminate()
        .map_err(|e| format!("clearing the scope: {e}"));
    let status = match status {
        Some(status) => Some(status),
        None => child.wait().ok(),
    };
    cleared?;
    let dom = readers.0.join().unwrap_or_default();
    let stderr = readers.1.join().unwrap_or_default();
    let _ = fs::write(&stderr_path, &stderr);
    Ok(Launched {
        argv,
        pid,
        cgroup,
        status: status.and_then(|s| s.code()),
        timed_out,
        elapsed_ms,
        dom,
        stderr,
    })
}

fn drain<R: Read>(stream: Option<R>) -> String {
    let mut bytes = Vec::new();
    if let Some(stream) = stream {
        let _ = stream.take(OUTPUT_MAX_BYTES).read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn read_cgroup(pid: u32) -> Result<String, String> {
    let path = format!("/proc/{pid}/cgroup");
    let text = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| format!("{path} has no unified entry"))
}

fn reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Every distinct `policies` path in an strace log, with the call and
/// its result, so the read path is shown rather than assumed.
pub(crate) fn policy_paths(trace: &Path) -> Result<(Vec<String>, Option<String>), String> {
    let text = fs::read_to_string(trace).map_err(|e| format!("{}: {e}", trace.display()))?;
    let mut seen = BTreeSet::new();
    let mut managed = None;
    for line in text.lines().filter(|l| l.contains("/policies")) {
        let call = line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.split('(').next())
            .unwrap_or("?");
        let path = line.split('"').nth(1).unwrap_or("?");
        if call == "openat" && path.ends_with("/policies/managed") && managed.is_none() {
            managed = Some(path.to_owned());
        }
        let result = line.rsplit(" = ").next().unwrap_or("?");
        let result = result.split(' ').take(3).collect::<Vec<_>>().join(" ");
        seen.insert(format!("{call} {path} = {result}"));
    }
    if seen.is_empty() {
        seen.insert("(no path containing /policies was touched)".to_owned());
    }
    Ok((seen.into_iter().collect(), managed))
}
