//! The stdin document's way in: a bounded read, the run record the run
//! directory holds, the document root, and the root-anchored read copy.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdlith_parse::{Event, Parser, Value};
use serde_json::json;
use webprobe_plan::policy::INPUT_MAX_BYTES;
use webprobe_report::{Code, Exit, RunTree, SCHEMA_VERSION};

use crate::Failure;

/// Read stdin to its end, refusing more than the input-size cap.
pub(crate) fn read_stdin() -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(INPUT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Failure::infra(format!("stdin: {error}")))?;
    if bytes.len() as u64 > INPUT_MAX_BYTES {
        return Err(Failure::coded(
            Code::InputTooLarge,
            format!("stdin exceeds the input size cap of {INPUT_MAX_BYTES} bytes"),
        ));
    }
    Ok(bytes)
}

/// `$XDG_STATE_HOME`, or `$HOME/.local/state` when it is unset, empty,
/// or relative, as the base directory specification requires.
pub(crate) fn state_home() -> Result<PathBuf, Failure> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from)
        && dir.is_absolute()
    {
        return Ok(dir);
    }
    match std::env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => Ok(home.join(".local").join("state")),
        _ => Err(persisted(
            "state directory: neither XDG_STATE_HOME nor HOME is an absolute path",
        )),
    }
}

/// The environment form of `--runs-dir`.
pub(crate) const RUNS_DIR_ENV: &str = "WEBPROBE_RUNS_DIR";

static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Choose the runs root for this process: the `--runs-dir` flag, else
/// `WEBPROBE_RUNS_DIR`, else nothing (the state directory decides). A
/// relative or empty path is refused, never resolved against the
/// working directory and never replaced by the default.
pub(crate) fn choose_runs_dir(flag: Option<PathBuf>) -> Result<(), String> {
    let (source, dir) = match flag {
        Some(dir) => ("--runs-dir".to_owned(), dir),
        None => match std::env::var_os(RUNS_DIR_ENV) {
            None => return Ok(()),
            Some(value) => (RUNS_DIR_ENV.to_owned(), PathBuf::from(value)),
        },
    };
    if !dir.is_absolute() {
        return Err(format!(
            "{source}: {:?} is not an absolute path; the runs directory is never resolved \
             against the working directory",
            dir
        ));
    }
    let _ = RUNS_DIR.set(dir);
    Ok(())
}

/// Whether the runs root was chosen by `--runs-dir` or its variable.
pub(crate) fn runs_dir_chosen() -> bool {
    RUNS_DIR.get().is_some()
}

/// The runs root: the chosen directory, else `<state>/webprobe/runs`.
pub(crate) fn runs_root() -> Result<PathBuf, Failure> {
    match RUNS_DIR.get() {
        Some(dir) => Ok(dir.clone()),
        None => Ok(state_home()?.join("webprobe").join("runs")),
    }
}

/// Create the run tree under the run id.
pub(crate) fn create_tree(id: &str) -> Result<RunTree, Failure> {
    let runs = runs_root()?;
    RunTree::create(&runs, id).map_err(|error| persisted(&error.to_string()))
}

/// The run id. `run` leases under it, so it comes from the ledger's
/// `issued-ids`, the same minter a grant's id comes from: no ledger, no
/// id, and the run stops here. `vet` never leases, so it consults no
/// ledger at all and mints from kernel entropy and the clock; its id is
/// never recorded in `issued-ids`. Missing entropy or clock still stops
/// either verb by name.
pub(crate) fn mint_id(verb: &str) -> Result<String, Failure> {
    if verb == "run" || verb == "session" {
        return crate::lease::ledger()
            .and_then(webprobe_lease::Ledger::mint)
            .map(|id| id.to_string())
            .map_err(crate::lease::lease_failure);
    }
    webprobe_lease::Ulid::fresh()
        .map(|id| id.to_string())
        .map_err(|error| Failure::infra(format!("run id: {error}")))
}

/// Write `input.kdl` verbatim through the run tree and prove it by
/// reading it back.
pub(crate) fn persist_input(tree: &RunTree, bytes: &[u8]) -> Result<String, Failure> {
    let digest = sha256(bytes);
    tree.write("input.kdl", bytes)
        .map_err(|error| persisted(&error.to_string()))?;
    verify(&tree.input_path(), &digest)?;
    Ok(digest)
}

fn verify(path: &Path, digest: &str) -> Result<(), Failure> {
    let read = fs::read(path).map_err(|error| persisted(&error.to_string()))?;
    if sha256(&read) == digest {
        Ok(())
    } else {
        Err(persisted(&format!(
            "{}: the persisted bytes differ from the input",
            path.display()
        )))
    }
}

/// The liveness lock a vet holds for its whole lifetime: an exclusive
/// flock on `run.lock` in the run tree, so prune can tell a live vet
/// from a finished one without any ledger. The file is created once and
/// never renamed or rewritten, so the flock always pins the inode a
/// prober opens. A concurrent probe holds the lock only for an instant;
/// anything longer is a holder this run cannot displace, so it fails
/// closed and names the file.
pub(crate) fn hold_run_lock(tree: &RunTree) -> Result<File, Failure> {
    let path = tree.path().join("run.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o666)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| persisted(&format!("{}: {error}", path.display())))?;
    for _ in 0..50 {
        // SAFETY: the descriptor is open for the duration of the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(persisted(&format!("{}: {error}", path.display())));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(persisted(&format!(
        "{}: another process holds the run's liveness lock",
        path.display()
    )))
}

fn persisted(detail: &str) -> Failure {
    Failure::coded(Code::PersistenceFailed, detail.to_owned())
}

/// The provenance the run record (`run.json`) is written from. Each
/// stage rewrites the whole record, so a killed run still holds what
/// was known when it died.
pub(crate) struct Provenance {
    started: Instant,
    value: serde_json::Value,
}

impl Provenance {
    /// The lease keys are present from the start, null or zero until
    /// the run leases, so every record carries them.
    pub(crate) fn open(tree: &RunTree, verb: &str) -> Self {
        Self {
            started: Instant::now(),
            value: json!({
                "schemaVersion": SCHEMA_VERSION,
                "runid": tree.id(),
                "verb": verb,
                "artifact_path": tree.path(),
                "class": null,
                "class_source": null,
                "purpose": null,
                "captures_executed": 0,
                "cache_key": null,
                "grant": null,
                "meters": null,
                "queued_ms": 0,
                "queue_outcome": null,
                "peaks": { "memory_bytes": null, "cpu_millicores": null },
                "browser": null,
                "serves": [],
            }),
        }
    }

    pub(crate) fn set_queue(&mut self, queued_ms: u64, outcome: &str) {
        self.value["queued_ms"] = json!(queued_ms);
        self.value["queue_outcome"] = json!(outcome);
    }

    /// How long a request waited before it left the queue unsettled.
    pub(crate) fn set_queued_ms(&mut self, queued_ms: u64) {
        self.value["queued_ms"] = json!(queued_ms);
    }

    pub(crate) fn set_grant(&mut self, grant: &webprobe_lease::GrantRecord) {
        self.value["grant"] = json!({
            "id": grant.id.to_string(),
            "class": grant.class.spelling(),
            "reservation_mem_mib": grant.reservation_mem_mib,
            "reservation_millicores": grant.reservation_millicores,
            "cgroup_path": grant.cgroup_path,
        });
    }

    /// The resolved binary: path, sha256, source and, once launched,
    /// the launch proof.
    pub(crate) fn set_browser(&mut self, browser: serde_json::Value) {
        self.value["browser"] = browser;
    }

    pub(crate) fn set_launch(&mut self, launch: serde_json::Value) {
        self.value["browser"]["launch"] = launch;
    }

    /// What each started serve holds: its root, origin, port, pid and
    /// the scope its child was witnessed in.
    pub(crate) fn set_serves(&mut self, serves: Vec<serde_json::Value>) {
        self.value["serves"] = serde_json::Value::Array(serves);
    }

    /// The `--map-host` rules the browser resolved under: each
    /// hostname, its loopback address, and its port (`null` where the
    /// url's own port is kept).
    pub(crate) fn set_host_map(&mut self, rules: Vec<serde_json::Value>) {
        self.value["host_map"] = serde_json::Value::Array(rules);
    }

    /// The identities the document's contexts declared, each with its
    /// context's name (`null` for an unnamed one); a property the
    /// context left out is `null`, the browser's own. Written only
    /// when a context declared one, so a run without it carries no
    /// key.
    pub(crate) fn set_identity(&mut self, identities: Vec<serde_json::Value>) {
        self.value["identity"] = serde_json::Value::Array(identities);
    }

    /// The run's proxy as the browser was told it, never a credential:
    /// the url, the declared bypass list and whether a credential was
    /// supplied (through a secret `param`). Written only when the
    /// document declared a proxy.
    pub(crate) fn set_proxy(&mut self, proxy: serde_json::Value) {
        self.value["proxy"] = proxy;
    }

    /// The run's TLS front: its hosts, the pinned SPKI hash, the
    /// certificates' digests, validity and file, and each listener with
    /// its upstream.
    pub(crate) fn set_tls(&mut self, front: serde_json::Value) {
        self.value["tls"] = front;
    }

    /// What the TLS front's listeners saw over the run: connections,
    /// refusals, and the first refusal reasons.
    pub(crate) fn set_tls_traffic(&mut self, traffic: serde_json::Value) {
        self.value["tls"]["traffic"] = traffic;
    }

    /// The run's meters, as the wire writes them.
    pub(crate) fn set_meters(&mut self, meters: &webprobe_report::Meters) {
        if let Ok(value) = serde_json::from_str(&webprobe_report::meters_object(meters)) {
            self.value["meters"] = value;
        }
    }

    pub(crate) fn set_memory_peak(&mut self, bytes: Option<u64>) {
        self.value["peaks"]["memory_bytes"] = json!(bytes);
    }

    pub(crate) fn set_cpu_peak(&mut self, millicores: u64) {
        self.value["peaks"]["cpu_millicores"] = json!(millicores);
    }

    pub(crate) fn set_input(&mut self, tree: &RunTree, bytes: usize, digest: &str) {
        self.value["input"] = json!({
            "path": tree.input_path(),
            "bytes": bytes,
            "sha256": digest,
        });
    }

    pub(crate) fn set_root(&mut self, root: &Path, source: &str, copy: &Path, digest: &str) {
        self.value["root"] = json!({ "path": root, "source": source });
        self.value["read_copy"] = json!({ "path": copy, "sha256": digest });
    }

    pub(crate) fn set_class(&mut self, class: &str, source: &str) {
        self.value["class"] = json!(class);
        self.value["class_source"] = json!(source);
    }

    /// What the document declared it is for: `check` or `extract`.
    pub(crate) fn set_purpose(&mut self, purpose: &str) {
        self.value["purpose"] = json!(purpose);
    }

    /// The run's memoisation key, `null` where none exists.
    pub(crate) fn set_cache_key(&mut self, key: Option<&str>) {
        self.value["cache_key"] = json!(key);
    }

    /// The key as recorded.
    pub(crate) fn cache_key(&self) -> Option<&str> {
        self.value["cache_key"].as_str()
    }

    /// The resolved browser's engine and version as the record holds
    /// them, `None` where no browser was resolved; each is `None`
    /// where it is not known.
    pub(crate) fn browser_id(&self) -> Option<webprobe_report::BrowserId> {
        let browser = self.value.get("browser").filter(|b| b.is_object())?;
        let text = |key: &str| browser.get(key).and_then(|v| v.as_str()).map(str::to_owned);
        Some(webprobe_report::BrowserId::new(
            text("engine"),
            text("version"),
        ))
    }

    /// How many required captures the run executed.
    pub(crate) fn set_captures_executed(&mut self, count: usize) {
        self.value["captures_executed"] = json!(count);
    }

    /// The worst-case iteration count of the document's nested loops,
    /// as vet computed it.
    pub(crate) fn set_loop_iterations(&mut self, iterations: u64) {
        self.value["loop_iterations"] = json!(iterations);
    }

    /// The files the host reads took in before the lease, each with its
    /// digest; a session appends its segments' as each is vetted.
    pub(crate) fn add_host_files(&mut self, files: Vec<serde_json::Value>) {
        let entry = &mut self.value["host_files"];
        if !entry.is_array() {
            *entry = json!([]);
        }
        if let Some(list) = entry.as_array_mut() {
            list.extend(files);
        }
    }

    /// The `har` header's captured artifact, once its bytes landed.
    pub(crate) fn set_har(&mut self, sha256: &str) {
        self.value["har"] = json!({ "path": "net/har.har", "sha256": sha256 });
    }

    /// The browser's own output as it landed in the run tree: its path,
    /// digest and length, how many bytes the browser wrote, and whether
    /// the cap cut the oldest of them.
    pub(crate) fn set_browser_log(&mut self, log: serde_json::Value) {
        self.value["browser_log"] = log;
    }

    /// The record as it stands, for the interim write of a stage.
    pub(crate) fn record(&self) -> &serde_json::Value {
        &self.value
    }

    /// The final record: the decided exit and verdict beside everything
    /// the run knew, and the record files that failed to land.
    pub(crate) fn final_record(
        &self,
        exit: Exit,
        retryable: bool,
        reason: &str,
        limits: &[webprobe_report::Limitation],
        unpersisted: &[String],
        captures_executed: Option<usize>,
    ) -> serde_json::Value {
        let mut record = self.value.clone();
        if let Some(count) = captures_executed {
            record["captures_executed"] = json!(count);
        }
        record["duration_ms"] = json!(self.started.elapsed().as_millis() as u64);
        // Wall clock, for retention: the run id carries the start.
        record["finished_at_ms"] = json!(webprobe_lease::now_ms().ok());
        record["elisions"] = json!([]);
        record["limitations"] = json!(
            limits
                .iter()
                .map(|limit| limit.to_string())
                .collect::<Vec<_>>()
        );
        record["secrets_bound"] = json!(0);
        // The leak scan never covers the input by design; vet binds no
        // secret, so nothing else is scanned either.
        record["declared_unscanned"] = json!(["input.kdl"]);
        record["unpersisted"] = json!(unpersisted);
        record["exit_code"] = json!(exit.code());
        record["exit_name"] = json!(exit.name());
        record["retryable"] = json!(retryable);
        record["verdict"] = json!(reason);
        record
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    webprobe_vet::sha256(bytes)
}

/// Where the document root came from.
#[derive(Clone, Copy)]
pub(crate) enum RootSource {
    Flag,
    Header,
    Cwd,
}

impl RootSource {
    pub(crate) fn name(self) -> &'static str {
        match self {
            RootSource::Flag => "flag",
            RootSource::Header => "header",
            RootSource::Cwd => "cwd",
        }
    }
}

/// The document root: `--root`, else the header's `root` resolved
/// against the working directory, else the working directory.
pub(crate) fn document_root(
    flag: Option<PathBuf>,
    text: &str,
) -> Result<(PathBuf, RootSource), Failure> {
    if let Some(root) = flag {
        return Ok((root, RootSource::Flag));
    }
    let cwd = std::env::current_dir()
        .map_err(|error| Failure::infra(format!("working directory: {error}")))?;
    match header_root(text)? {
        Some(written) => {
            let root = cwd
                .join(written.as_ref())
                .canonicalize()
                .ok()
                .filter(|root| root.is_dir());
            root.map(|root| (root, RootSource::Header)).ok_or_else(|| {
                Failure::invalid(format!(
                    "header root {written:?} does not resolve to a directory under {}",
                    cwd.display()
                ))
            })
        }
        None => cwd
            .canonicalize()
            .map(|cwd| (cwd, RootSource::Cwd))
            .map_err(|error| Failure::infra(format!("working directory: {error}"))),
    }
}

/// The string argument of `probe`'s `root` child, when the document
/// parses far enough to have one. A parse error is left for the reader
/// to report against the read copy.
fn header_root(text: &str) -> Result<Option<Cow<'_, str>>, Failure> {
    let mut parser = Parser::new(text);
    let mut open: Vec<Cow<'_, str>> = Vec::new();
    let mut found = None;
    let mut awaiting = false;
    while let Ok(Some(event)) = parser.next_event() {
        match event.item {
            Event::Node { name, .. } => {
                open.push(name);
                awaiting = open.len() == 2 && open[0] == "probe" && open[1] == "root";
            }
            Event::Entry(entry) if awaiting && entry.name.is_none() => {
                awaiting = false;
                if let Value::String(path) = entry.value {
                    if found.is_some() {
                        return Err(Failure::invalid(
                            "the header declares more than one root".to_owned(),
                        ));
                    }
                    found = Some(path);
                }
            }
            Event::Children => awaiting = false,
            Event::End => {
                awaiting = false;
                open.pop();
            }
            _ => {}
        }
    }
    Ok(found)
}

/// Create the copy of the input that kdlith reads, in the document
/// root so imports resolve there. `slot` holds its path from the moment
/// the file exists, so whoever empties the slot removes the copy: the
/// run once the read ends or on any failure, the signal watcher on an
/// interrupt. Its run-unique name keeps a copy left by a killed process
/// out of every later run's resolution.
pub(crate) fn read_copy(
    root: &Path,
    run: &RunTree,
    bytes: &[u8],
    slot: &mut Option<PathBuf>,
) -> Result<PathBuf, Failure> {
    let path = root.join(format!(".webprobe-input-{}.kdl", run.id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| persisted(&format!("{}: {error}", path.display())))?;
    *slot = Some(path.clone());
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| persisted(&format!("{}: {error}", path.display())))?;
    verify(&path, &sha256(bytes))?;
    Ok(path)
}

/// Remove the read copy; a copy that cannot be removed fails the run.
pub(crate) fn remove_read_copy(path: &Path) -> Result<(), Failure> {
    fs::remove_file(path).map_err(|error| persisted(&format!("{}: {error}", path.display())))
}
