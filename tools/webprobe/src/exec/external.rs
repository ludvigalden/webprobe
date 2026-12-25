//! The external node toolchain: how the audit steps reach their
//! pinned packages — never bundled, resolved through the global pnpm
//! or npx at run time, PATH-empty like a browser launch, fail-closed
//! when the toolchain is missing.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value as Json;
use webprobe_lease::{Program, Stream};
use webprobe_provider::subprocess::Launcher;
use webprobe_report::Code;

use crate::Failure;

/// The pinned external specs. Third-party tools, never bundled assets
/// and never crate dependencies; the pin moves only as a deliberate
/// recorded change.
pub(crate) const AXE_CORE_SPEC: &str = "axe-core@4.14.0";
pub(crate) const LIGHTHOUSE_SPEC: &str = "lighthouse@13.6.0";

/// How long a package fetch may take when the step names no shorter
/// bound, and the most any one step may name.
const FETCH_DEFAULT_MS: u64 = 180_000;
const FETCH_CEILING_MS: u64 = 600_000;
/// The Lighthouse run's own bounds: a full audit takes tens of seconds.
const RUN_DEFAULT_MS: u64 = 300_000;
/// The most any one external-tool step may name, whatever its own
/// default; the in-page audit run shares it.
pub(crate) const RUN_CEILING_MS: u64 = 600_000;

pub(crate) fn fetch_bound(timeout_ms: Option<u64>) -> Duration {
    Duration::from_millis(timeout_ms.unwrap_or(FETCH_DEFAULT_MS).min(FETCH_CEILING_MS))
}

pub(crate) fn run_bound(timeout_ms: Option<u64>) -> Duration {
    Duration::from_millis(timeout_ms.unwrap_or(RUN_DEFAULT_MS).min(RUN_CEILING_MS))
}

/// The most bundle or report text one run answers; past it the tool is
/// judged broken, not read partially.
const ANSWER_CAP: usize = 32 * 1024 * 1024;
/// What of a tool's stderr a failure message carries: the tail names
/// the cause without dumping a package manager's progress lines.
const MESSAGE_TAIL: usize = 2048;
/// How long a killed tool may take to die once told to.
const KILL_GRACE: Duration = Duration::from_secs(2);

/// Resolves the axe-core bundle out of a dlx install: the toolchain
/// puts the install's `node_modules/.bin` first on the child's PATH,
/// so the package root is one dirname away.
const AXE_RESOLVER: &str = "const fs=require('fs'),path=require('path');\
const bin=process.env.PATH.split(path.delimiter)\
.find(function(p){return p.slice(-17)==='node_modules/.bin'});\
if(!bin){process.stderr.write('no node_modules/.bin on the tool PATH\\n');process.exit(3)}\
try{process.stdout.write(\
fs.readFileSync(path.join(path.dirname(bin),'axe-core','axe.min.js'),'utf8'))}\
catch(e){process.stderr.write('no axe-core bundle: '+e.message+'\\n');process.exit(4)}";

/// The toolchain the host answers with: pnpm preferred, npx the
/// fallback, and the node both need — resolved from the run's PATH.
struct Toolchain {
    runner: PathBuf,
    /// `true` for pnpm (`dlx` spelling), `false` for npx (`--yes`).
    pnpm: bool,
    node: PathBuf,
}

fn resolve_toolchain() -> Result<Toolchain, Failure> {
    let refused = || {
        Failure::coded(
            Code::NodeToolchainUnavailable,
            "no pnpm or npx on PATH: an external-tool audit step needs the global node \
             toolchain, and it is not installed here"
                .to_owned(),
        )
    };
    let search = |name: &str| -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?.to_string_lossy().into_owned();
        path.split(':')
            .filter(|dir| !dir.is_empty())
            .find_map(|dir| {
                let full = Path::new(dir).join(name);
                full.is_file().then_some(full)
            })
    };
    // A runner without the node its scripts' shebangs name would only
    // move the failure into the child, so both resolve up front.
    let (runner, pnpm) = match (search("pnpm"), search("npx")) {
        (Some(pnpm), _) => (pnpm, true),
        (None, Some(npx)) => (npx, false),
        (None, None) => return Err(refused()),
    };
    let Some(node) = search("node") else {
        return Err(refused());
    };
    Ok(Toolchain { runner, pnpm, node })
}

impl Toolchain {
    /// The child's environment: empty but for a PATH built from the
    /// resolved tools' own directories, the HOME the toolchain caches
    /// under, the machine's package-store facts, and how this host
    /// reaches the registry (its proxy, the CA bundle that proxy needs,
    /// and npm's own `npm_config_*` settings).
    fn program(&self, env: &[(&str, String)]) -> Program {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for dir in [self.runner.parent(), self.node.parent()]
            .into_iter()
            .flatten()
        {
            if !dirs.iter().any(|seen| seen == dir) {
                dirs.push(dir.to_path_buf());
            }
        }
        let mut path = dirs
            .iter()
            .map(|dir| dir.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":");
        path.push_str(":/usr/bin:/bin");
        let mut program = Program::new(&self.runner)
            .env_clear()
            .env("PATH", path)
            .env("LANG", "C.UTF-8")
            .stdin(Stream::Null)
            .stdout(Stream::Piped)
            .stderr(Stream::Piped);
        for (name, value) in std::env::var_os("HOME")
            .map(|home| ("HOME", home.to_string_lossy().into_owned()))
            .into_iter()
            .chain(
                [
                    "PNPM_STORE",
                    "NPM_CONFIG_CACHE",
                    "NPM_CONFIG_REGISTRY",
                    "XDG_CACHE_HOME",
                ]
                .iter()
                .filter_map(|name| {
                    std::env::var_os(name)
                        .map(|value| (*name, value.to_string_lossy().into_owned()))
                }),
            )
        {
            program = program.env(name, value);
        }
        for (name, value) in std::env::vars_os() {
            let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
                continue;
            };
            if reaches_registry(name) {
                program = program.env(name, value);
            }
        }
        for (name, value) in env {
            program = program.env(*name, value);
        }
        program
    }

    /// The dlx spelling of one command beside the spec: for a package
    /// without a bin of its own (axe-core), the command is `node -e`
    /// with the spec riding `--package`.
    fn argv(&self, spec: &str, command: &[&str]) -> Vec<String> {
        let mut argv = vec!["--package".to_owned(), spec.to_owned()];
        argv.extend(command.iter().map(|word| (*word).to_owned()));
        if self.pnpm {
            argv.insert(0, "dlx".to_owned());
        } else {
            argv.insert(0, "--yes".to_owned());
        }
        argv
    }

    /// The dlx spelling of the spec's own bin (Lighthouse): the spec
    /// itself is the command, exactly the shape each runner documents.
    fn argv_direct(&self, spec: &str, args: &[String]) -> Vec<String> {
        let mut argv = vec![spec.to_owned()];
        argv.extend(args.iter().cloned());
        if self.pnpm {
            argv.insert(0, "dlx".to_owned());
        } else {
            argv.insert(0, "--yes".to_owned());
        }
        argv
    }
}

/// One bounded tool run's answer: its exit status, stdout and stderr.
struct ToolAnswer {
    code: Option<i32>,
    out: Vec<u8>,
    err: Vec<u8>,
}

/// One bounded tool run: the child starts through the provider
/// launcher, under the run's held grant, and both streams are
/// drained. A run past its deadline is killed through the ladder
/// and answered as a timeout.
fn run(
    spawner: &dyn Launcher,
    program: Program,
    argv: Vec<String>,
    deadline: Duration,
) -> Result<ToolAnswer, Failure> {
    let mut program = program;
    for arg in argv {
        program = program.arg(arg);
    }
    let mut child = spawner.launch(program).map_err(|why| {
        Failure::coded(
            Code::NodeToolchainUnavailable,
            format!("the audit tool never started under the run's grant: {why}"),
        )
    })?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || (drain(stdout.as_mut()), drain(stderr.as_mut())));
    let until = Instant::now() + deadline;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status.code()),
            Ok(None) => {}
            Err(why) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Failure::coded(
                    Code::NodePackageFailed,
                    format!("the audit tool could not be waited on: {why}"),
                ));
            }
        }
        if Instant::now() >= until {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let Some(code) = status else {
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        let grace = Instant::now() + KILL_GRACE;
        while Instant::now() < grace {
            if child.try_wait().is_ok_and(|waited| waited.is_some()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        return Err(Failure::coded(
            Code::ExternalToolTimeout,
            format!(
                "the audit tool answered within neither its bound of {} ms nor its kill grace",
                deadline.as_millis()
            ),
        ));
    };
    let (out, err) = reader.join().map_err(|_| {
        Failure::coded(
            Code::NodePackageFailed,
            "the audit tool's output was lost".to_owned(),
        )
    })?;
    if out.len() > ANSWER_CAP || err.len() > ANSWER_CAP {
        return Err(Failure::coded(
            Code::NodePackageFailed,
            "the audit tool answered past the 32 MiB bound".to_owned(),
        ));
    }
    Ok(ToolAnswer { code, out, err })
}

/// One stream drained to its end, keeping at most one byte past the
/// cap so the bound is detectable while the tool never blocks on a
/// full pipe: whatever the cap rejects is read and dropped.
fn drain<R: std::io::Read>(stream: Option<&mut R>) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut sink = [0u8; 8192];
    let Some(stream) = stream else {
        return kept;
    };
    loop {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => return kept,
            Ok(read) => {
                if kept.len() < ANSWER_CAP + 1 {
                    let room = ANSWER_CAP + 1 - kept.len();
                    kept.extend_from_slice(&sink[..read.min(room)]);
                }
            }
        }
    }
}

/// The tail of a tool's stderr, what a failure message carries. One that
/// was cut starts at a word: half a secret would not be known as one.
fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    let mut cut = text.len().saturating_sub(MESSAGE_TAIL);
    while !text.is_char_boundary(cut) {
        cut += 1;
    }
    if cut == 0 {
        return text.to_owned();
    }
    text[cut..].split_once(char::is_whitespace).map_or_else(
        || format!("(a word of {} bytes, left out)", text.len()),
        |(_, whole)| whole.to_owned(),
    )
}

/// Resolve the pinned axe-core bundle text through the toolchain. The
/// fetch is one short-lived child under the grant; its stdout is the
/// bundle, verbatim.
pub(crate) fn axe_bundle(spawner: &dyn Launcher, deadline: Duration) -> Result<String, Failure> {
    let toolchain = resolve_toolchain()?;
    let argv = toolchain.argv(AXE_CORE_SPEC, &["node", "-e", AXE_RESOLVER]);
    let ToolAnswer { code, out, err } = run(spawner, toolchain.program(&[]), argv, deadline)?;
    match code {
        Some(0) if !out.is_empty() => Ok(String::from_utf8_lossy(&out).into_owned()),
        Some(0) => Err(Failure::coded(
            Code::NodePackageFailed,
            format!("{AXE_CORE_SPEC} resolved to an empty bundle"),
        )),
        other => Err(Failure::coded(
            Code::NodePackageFailed,
            format!(
                "{AXE_CORE_SPEC} did not resolve through {}: {}; {}",
                toolchain.runner.display(),
                other.map_or_else(
                    || "a signal ended it".to_owned(),
                    |code| format!("exit {code}")
                ),
                tail(&err)
            ),
        )),
    }
}

/// One Lighthouse audit of `url`, its own chromium pointed at the
/// run's full-class binary through `CHROME_PATH` — a second browser
/// process inside the grant's scope, so its memory and CPU count
/// against the run's budget and the scope's teardown kills it. The
/// JSON report is the answer.
pub(crate) fn lighthouse(
    spawner: &dyn Launcher,
    url: &str,
    categories: &[String],
    chrome: &Path,
    deadline: Duration,
) -> Result<Json, Failure> {
    let toolchain = resolve_toolchain()?;
    let mut command = vec![
        url.to_owned(),
        "--output=json".to_owned(),
        "--output-path=stdout".to_owned(),
        "--quiet".to_owned(),
        "--chrome-flags=--headless=new --no-sandbox".to_owned(),
    ];
    if !categories.is_empty() {
        command.push(format!("--only-categories={}", categories.join(",")));
    }
    let argv = toolchain.argv_direct(LIGHTHOUSE_SPEC, &command);
    let env = [("CHROME_PATH", chrome.to_string_lossy().into_owned())];
    let ToolAnswer { code, out, err } = run(spawner, toolchain.program(&env), argv, deadline)?;
    match code {
        Some(0) => serde_json::from_slice(&out).map_err(|why| {
            Failure::coded(
                Code::NodePackageFailed,
                format!(
                    "{LIGHTHOUSE_SPEC} answered no parsable report: {why}; {}",
                    tail(&err)
                ),
            )
        }),
        other => Err(Failure::coded(
            Code::NodePackageFailed,
            format!("{LIGHTHOUSE_SPEC} exited {other:?}; {}", tail(&err)),
        )),
    }
}

/// Whether a variable of webprobe's own environment says how this host
/// reaches the package registry: without them a runner behind a proxy,
/// or a proxy that re-signs TLS, fails to resolve any package.
fn reaches_registry(name: &str) -> bool {
    const NAMES: [&str; 7] = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ];
    NAMES.iter().any(|known| known.eq_ignore_ascii_case(name))
        || name
            .get(..11)
            .is_some_and(|head| head.eq_ignore_ascii_case("npm_config_"))
}
