//! The binary a `run` case resolves: overrides, shared caches they may
//! hide in, a lightpanda only on PATH, fake managed installs, and a
//! stand-in relmap serving a build, all built in the case's scratch
//! from the stand-ins in `run/bin/`.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::manifest::Case;

/// The managed version every fake install records.
const VERSION: &str = "1.0.0.0";
/// A version's in-use lock sits beside its directory.
const INUSE_SUFFIX: &str = ".inuse.lock";

/// What the case arranged, for the checks after the run.
pub(crate) struct Arranged {
    /// The install root of a fake managed install.
    pub(crate) install: Option<PathBuf>,
    /// The binary the run should resolve, when it resolves one.
    pub(crate) expected: Option<PathBuf>,
    /// The CDP trace file the stand-in appends to, when the case asked
    /// for one.
    pub(crate) trace: Option<PathBuf>,
    /// The version's in-use lock, held exclusively for the run as a
    /// prune removing the version would hold it.
    _held: Option<fs::File>,
    /// The stand-in relmap: where it records being asked, and the hold
    /// file its record names.
    relmap: Option<Relmap>,
}

/// A stand-in relmap's traces in the case's scratch.
pub(crate) struct Relmap {
    /// Its arguments, one per line, written when it is asked.
    args: PathBuf,
    /// The library it was handed on stdin.
    stdin: PathBuf,
    /// The served entry's hold file.
    hold: PathBuf,
    /// The `SigBlk` it started with, one line.
    mask: PathBuf,
}

/// Arrange the case's binaries and add the environment and flags that
/// name them. `full=` and `light=` give an override; `install=` a
/// managed install. Returns nothing to check for a case naming none.
pub(crate) fn arrange(
    case: &Case,
    suite: &Path,
    scratch: &Path,
    home: &Path,
    command: &mut Command,
    args: &mut Vec<String>,
) -> Result<Arranged, String> {
    let stubs = suite.join("run").join("bin");
    let cdp = case.option("cdp") == Some("yes");
    let mut arranged = Arranged {
        install: None,
        expected: None,
        trace: None,
        _held: None,
        relmap: None,
    };
    if let Some(shape) = case.option("trace") {
        if !matches!(shape, "no-input" | "methods") {
            return Err(format!("trace={shape} is not no-input or methods"));
        }
        arranged.trace = Some(scratch.join("cdp-trace"));
    }
    let mut path = "/usr/bin:/bin".to_owned();
    for (key, stub, flag, env) in [
        ("full", "chrome", "--browser-path", "WEBPROBE_BROWSER_PATH"),
        (
            "light",
            "lightpanda",
            "--light-binary",
            "WEBPROBE_LIGHT_BINARY",
        ),
    ] {
        let Some(spec) = case.option(key) else {
            continue;
        };
        if spec == "path-only" {
            // Reachable on PATH alone: the run must never find it there.
            let dir = scratch.join("pathbin");
            make_dir(&dir)?;
            copy_exec(&stubs.join(stub), &dir.join(stub), true)?;
            path = format!("{}:{path}", dir.display());
            continue;
        }
        let source = match spec {
            // The CDP-speaking stand-in this tool re-executes.
            "cdpstub" => Some(cdp_stub(
                scratch,
                stub,
                None,
                arranged.trace.as_deref(),
                Traffic {
                    net: case.option("net"),
                    pages: case.option("pages"),
                },
            )?),
            // The same stand-in answering the verified light build's
            // version line, so a full-declared run resolves a lightpanda
            // declaration.
            "cdpstub-light" => Some(cdp_stub(
                scratch,
                stub,
                Some("chromium-light"),
                arranged.trace.as_deref(),
                Traffic {
                    net: case.option("net"),
                    pages: case.option("pages"),
                },
            )?),
            _ => None,
        };
        let (given, expected) = override_path(spec, stub, &stubs, scratch, home, command, source)?;
        arranged.expected = expected;
        match case.option("via") {
            Some("flag") => args.extend([flag.to_owned(), given]),
            None | Some("env") => {
                command.env(env, given);
            }
            Some(other) => return Err(format!("via={other} is not flag or env")),
        }
    }
    if let Some(also) = case.option("env-also") {
        // An environment override beside the flag: the flag must win.
        let (key, value) = also
            .split_once(':')
            .ok_or_else(|| format!("env-also={also} is not KEY:missing"))?;
        if value != "missing" {
            return Err(format!("env-also={also}: only `missing` is supported"));
        }
        command.env(key, scratch.join("nowhere").join("binary"));
    }
    if let Some(kind) = case.option("install") {
        let root = match case.option("install-root") {
            None => {
                let root = scratch.join("browsers");
                command.env("WEBPROBE_BROWSERS_HOME", &root);
                root
            }
            // The default root under HOME, with no explicit root named.
            Some("default") => home.join(".local/share/webprobe/browsers"),
            Some(other) => return Err(format!("install-root={other} is not default")),
        };
        let stub = match kind {
            "chromium" => "chrome",
            "lightpanda" => "lightpanda",
            other => return Err(format!("install={other} is not chromium or lightpanda")),
        };
        let artifact = match case.option("artifact") {
            None => None,
            // The record of an installer other than webprobe: a pinned
            // artifact's sha256 and size, fetched from another URL.
            Some("pinned-foreign") => Some(pinned_artifact(kind)?),
            Some(other) => return Err(format!("artifact={other} is not pinned-foreign")),
        };
        // A launched install needs the CDP stand-in; an install the run
        // never launches keeps the shell stand-in.
        let source = if cdp {
            cdp_stub(
                scratch,
                stub,
                None,
                None,
                Traffic {
                    net: case.option("net"),
                    pages: case.option("pages"),
                },
            )?
        } else {
            stubs.join(stub)
        };
        let binary = install(&root, kind, &source, stub, artifact)?;
        if case.option("tamper") == Some("yes") {
            let mut bytes = fs::read(&binary).map_err(|e| format!("{}: {e}", binary.display()))?;
            bytes.extend_from_slice(b"# altered after install\n");
            fs::write(&binary, bytes).map_err(|e| format!("{}: {e}", binary.display()))?;
        }
        if case.option("hold-inuse") == Some("yes") {
            let lock = root.join(kind).join(format!("{VERSION}{INUSE_SUFFIX}"));
            arranged._held = Some(hold_exclusive(&lock)?);
        }
        if arranged.expected.is_none() {
            arranged.expected = Some(binary);
        }
        arranged.install = Some(root);
    }
    if let Some(shape) = case.option("relmap") {
        let dir = scratch.join("relmap");
        make_dir(&dir)?;
        let class = case.option("served-class").unwrap_or("full");
        let (stand_in, served) = relmap(shape, class, &dir, scratch, arranged.trace.as_deref())?;
        // A served build replaces the managed install's expectation,
        // never an override's: an override wins over relmap.
        let overridden = case.option("full").is_some() || case.option("light").is_some();
        if let Some(served) = served
            && !overridden
        {
            arranged.expected = Some(served);
        }
        match shape {
            // Found on PATH alone, with no RELMAP_BIN.
            "served-path" => path = format!("{}:{path}", dir.display()),
            "bin-empty" => {
                command.env("RELMAP_BIN", "");
            }
            "bin-missing" => {
                command.env("RELMAP_BIN", dir.join("nowhere"));
            }
            _ => {
                command.env("RELMAP_BIN", &stand_in);
            }
        }
        if case.option("hold-served") == Some("yes") {
            // relmap's `store gc` holds an entry it removes exclusively.
            arranged._held = Some(hold_exclusive(&dir.join("served.hold"))?);
        }
        arranged.relmap = Some(Relmap {
            args: dir.join("args"),
            stdin: dir.join("stdin"),
            hold: dir.join("served.hold"),
            mask: dir.join("relmap.mask"),
        });
    }
    command.env("PATH", path);
    Ok(arranged)
}

/// A stand-in relmap answering `tools path --json --library -` as the
/// serving relmap does, for both classes' requests, and the binary it
/// serves when it serves one. The shapes: `served` and `served-path`
/// serve the CDP stand-in as the committed manifest's pin for the host;
/// `refused` exits 3 naming a digest mismatch; `malformed` exits 2;
/// `foreign` serves a download no pin names; `tampered` serves a binary
/// whose bytes are not the ones its record names; `bin-empty` and
/// `bin-missing` leave no relmap a run may ask. Returns the stand-in and
/// the binary a run of `class` (`full`, `light`) is served.
fn relmap(
    shape: &str,
    class: &str,
    dir: &Path,
    scratch: &Path,
    trace: Option<&Path>,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    let stand_in = dir.join("relmap");
    let hold = dir.join("served.hold");
    fs::write(&hold, b"").map_err(|e| format!("{}: {e}", hold.display()))?;
    let mut served = None;
    let mut answers = Vec::new();
    for (kind, tool, stub) in [
        ("chromium", "chrome", "chrome"),
        ("lightpanda", "lightpanda", "lightpanda"),
    ] {
        let request = format!("webprobe-browsers.{tool}");
        let pin = pinned_artifact(kind)?;
        let binary = cdp_stub(
            scratch,
            stub,
            None,
            trace,
            Traffic {
                net: None,
                pages: None,
            },
        )?;
        let bytes = fs::read(&binary).map_err(|e| format!("{}: {e}", binary.display()))?;
        let mut sha256 = crate::run::sha256(&bytes);
        let mut fetch_sha256 = pin.sha256.clone();
        if shape == "foreign" {
            fetch_sha256 = "0".repeat(64);
        }
        if shape == "tampered" {
            sha256 = "f".repeat(64);
        }
        let header = serde_json::json!({
            "type": "header", "schema": "relmap-tools/1", "query": "tools path",
            "root": null, "platform": "linux-fixture", "store": dir, "map_local": [],
        });
        let (exit, record) = match shape {
            "refused" => (
                3,
                serde_json::json!({
                    "type": "tool", "name": request, "request": request,
                    "state": "tool-checksum-mismatch", "version": pin.version,
                    "bins": [], "fetches": [], "hold": null, "prefix": null,
                    "cause": "the download hashes to another sha256 than the one pinned",
                }),
            ),
            _ => (
                0,
                serde_json::json!({
                    "type": "tool", "name": request, "request": request,
                    "range": "*", "chosen": "listed",
                    "library": {"name": "webprobe-browsers", "digest": "sha256:fixture"},
                    "state": "ok", "version": pin.version, "key": "fixture",
                    "prefix": dir,
                    "bins": [{"name": stub, "path": binary, "sha256": sha256}],
                    "fetches": [{
                        "url": pin.url, "sha256": fetch_sha256, "bytes": pin.size,
                        "origin": "pinned",
                    }],
                    "hold": hold,
                }),
            ),
        };
        let answer = dir.join(format!("{tool}.json"));
        fs::write(&answer, format!("{header}\n{record}\n"))
            .map_err(|e| format!("{}: {e}", answer.display()))?;
        answers.push((request, answer, exit));
        let wanted = if class == "light" {
            "lightpanda"
        } else {
            "chromium"
        };
        if exit == 0 && kind == wanted {
            served = Some(binary);
        }
    }
    let mut script = String::from("#!/bin/sh\n");
    // The mask the stand-in starts with, read as its first act and in a
    // command substitution: the shell clears its own mask once it forks
    // a plain command, so a child forked for one would read a clear
    // mask whatever the stand-in was handed. A child forked for the
    // substitution has the mask the stand-in began with.
    script.push_str(&format!(
        "printf '%s\\n' \"$(sed -n 's/^SigBlk:[[:space:]]*//p' /proc/self/status)\" > {}\n",
        dir.join("relmap.mask").display()
    ));
    script.push_str(&format!(
        "for a in \"$@\"; do printf '%s\\n' \"$a\"; done > {}\n",
        dir.join("args").display()
    ));
    script.push_str(&format!("cat > {}\n", dir.join("stdin").display()));
    if shape == "malformed" {
        script.push_str(
            "echo 'error[RELMAP-RUN046]: the carried library declares a run step' >&2\nexit 2\n",
        );
    } else {
        for (request, answer, exit) in &answers {
            script.push_str(&format!(
                "case \" $* \" in *\" {request} \"*) cat {}; {}exit {exit};; esac\n",
                answer.display(),
                if *exit == 3 {
                    format!("echo 'error[RELMAP-TOOL006]: {request}: checksum mismatch' >&2; ")
                } else {
                    String::new()
                }
            ));
        }
        script.push_str("echo 'error: no such request' >&2\nexit 2\n");
    }
    fs::write(&stand_in, script).map_err(|e| format!("{}: {e}", stand_in.display()))?;
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("{}: {e}", stand_in.display()))?;
    Ok((stand_in, served))
}

/// The override as given and the realpath the run should launch. The
/// shapes are the suite header's `full=`/`light=` values; `stand_in` is
/// the CDP stand-in's path for the `cdpstub` shape.
fn override_path(
    spec: &str,
    stub: &str,
    stubs: &Path,
    scratch: &Path,
    home: &Path,
    command: &mut Command,
    stand_in: Option<PathBuf>,
) -> Result<(String, Option<PathBuf>), String> {
    let s = |p: &Path| p.to_string_lossy().into_owned();
    match spec {
        "stub" => {
            let real = stubs.join(stub);
            Ok((s(&real), Some(real)))
        }
        // The CDP-speaking stand-in: this binary re-executed in stub
        // mode, wrapped so the launch shape is an executable file.
        "cdpstub" | "cdpstub-light" => {
            let path = stand_in.ok_or("the CDP stand-in was not staged")?;
            Ok((s(&path), Some(path)))
        }
        "relative" => Ok((format!("bin/{stub}"), None)),
        // Resolves, but fails every launch form.
        "broken" => {
            let path = scratch.join("broken").join(stub);
            make_dir(path.parent().ok_or("no parent")?)?;
            fs::write(&path, b"#!/bin/sh\nexit 7\n")
                .map_err(|e| format!("{}: {e}", path.display()))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok((s(&path), Some(path)))
        }
        "missing" => Ok((s(&scratch.join("nowhere").join(stub)), None)),
        "noexec" => {
            let dir = scratch.join("noexec");
            make_dir(&dir)?;
            copy_exec(&stubs.join(stub), &dir.join(stub), false)?;
            Ok((s(&dir.join(stub)), None))
        }
        "directory" => {
            let dir = scratch.join("a-directory");
            make_dir(&dir)?;
            Ok((s(&dir), None))
        }
        // A symlink outside every cache whose target is a copy inside
        // PLAYWRIGHT_BROWSERS_PATH.
        "link-into-playwright" => {
            let cache = scratch.join("pw");
            let inside = cache.join("chromium-1").join(stub);
            make_dir(inside.parent().ok_or("no parent")?)?;
            copy_exec(&stubs.join(stub), &inside, true)?;
            command.env("PLAYWRIGHT_BROWSERS_PATH", &cache);
            let link = scratch.join("innocent").join(stub);
            make_dir(link.parent().ok_or("no parent")?)?;
            symlink(&inside, &link).map_err(|e| format!("{}: {e}", link.display()))?;
            Ok((s(&link), None))
        }
        // A copy inside XDG_CACHE_HOME's ms-playwright, named directly.
        "in-xdg-cache" => {
            let cache = scratch.join("xdg-cache");
            let inside = cache.join("ms-playwright").join("chromium-1").join(stub);
            make_dir(inside.parent().ok_or("no parent")?)?;
            copy_exec(&stubs.join(stub), &inside, true)?;
            command.env("XDG_CACHE_HOME", &cache);
            Ok((s(&inside), None))
        }
        // HOME/.cache is a symlink to a cache on another mount, and the
        // override names the cache by its real path, so only a realpath
        // comparison sees that it is HOME's ms-playwright.
        "aliased-home-cache" => {
            let tether = scratch.join("tether").join("cache");
            let inside = tether.join("ms-playwright").join("chromium-1").join(stub);
            make_dir(inside.parent().ok_or("no parent")?)?;
            copy_exec(&stubs.join(stub), &inside, true)?;
            symlink(&tether, home.join(".cache"))
                .map_err(|e| format!("{}/.cache: {e}", home.display()))?;
            Ok((s(&inside), None))
        }
        other => Err(format!(
            "override shape {other} is not stub, broken, relative, missing, noexec, directory, \
             link-into-playwright, in-xdg-cache, aliased-home-cache or path-only"
        )),
    }
}

/// What a stand-in serves beyond the launch proof: `net=` synthetic
/// network traffic, and `pages=` a page set it answers reads and clicks
/// from (`catalog`: three paginated pages of four items).
#[derive(Clone, Copy)]
struct Traffic<'a> {
    net: Option<&'a str>,
    pages: Option<&'a str>,
}

/// The CDP stand-in for `stub` (`chrome`/`lightpanda`): a wrapper
/// re-executing this tool in stand-in mode, staged in the case's
/// scratch. `mode` overrides the stand-in mode the stub name picks.
fn cdp_stub(
    scratch: &Path,
    stub: &str,
    mode: Option<&str>,
    trace: Option<&Path>,
    served: Traffic<'_>,
) -> Result<PathBuf, String> {
    let dir = scratch.join("cdp");
    make_dir(&dir)?;
    let path = dir.join(stub);
    let exe = std::env::current_exe().map_err(|e| format!("this tool's path: {e}"))?;
    let mode = mode.map_or_else(
        || {
            if stub == "chrome" {
                "chromium".to_owned()
            } else {
                "lightpanda".to_owned()
            }
        },
        str::to_owned,
    );
    // The trace argument is baked in: the launcher clears the child's
    // environment, so an env var would never reach the stand-in.
    let trace = trace.map_or_else(String::new, |path| {
        format!(" --webprobe-fixture-trace={}", path.display())
    });
    let traffic = served.net.map_or_else(String::new, |mode| {
        format!(" --webprobe-fixture-net={mode}")
    });
    let traffic = served.pages.map_or(traffic.clone(), |site| {
        format!("{traffic} --webprobe-fixture-pages={site}")
    });
    fs::write(
        &path,
        format!(
            "#!/bin/sh\nexec {} __cdpstub {}{}{} \"$@\"\n",
            exe.display(),
            mode,
            trace,
            traffic
        ),
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// A fake managed install of `kind` at the fixture version: the stub as
/// its binary, an INSTALL_INFO recording the binary's sha256 and a
/// local artifact, and `current` pointing at it. Returns the binary.
fn install(
    root: &Path,
    kind: &str,
    stub: &Path,
    name: &str,
    artifact: Option<Pin>,
) -> Result<PathBuf, String> {
    let version = artifact
        .as_ref()
        .map_or(VERSION, |pin| pin.version.as_str());
    let kind_dir = root.join(kind);
    let dir = kind_dir.join(version);
    make_dir(&dir)?;
    let binary = dir.join(name);
    copy_exec(stub, &binary, true)?;
    let bytes = fs::read(&binary).map_err(|e| format!("{}: {e}", binary.display()))?;
    let chromium = kind == "chromium";
    let info = serde_json::json!({
        "schemaVersion": 1,
        "kind": kind,
        "variant": if chromium { Some("full") } else { None },
        "version": version,
        "revision": if chromium { Some("1") } else { None },
        "platform": "linux-fixture",
        "url": artifact.as_ref().map_or_else(
            || format!("file://{}/artifact", root.display()),
            |_| "https://mirror.example.test/browser.zip".to_owned(),
        ),
        "sha256": artifact.as_ref().map_or_else(|| "0".repeat(64), |pin| pin.sha256.clone()),
        "size": artifact.as_ref().map_or(bytes.len() as u64, |pin| pin.size),
        "binary": name,
        "binary_sha256": crate::run::sha256(&bytes),
        "installed_at_ms": 1,
        "branding": if chromium { Some("google") } else { None },
        "policy_path": if chromium {
            // The corrected read path an install records today: absent
            // on the host, so a realized run carries the shadow bind.
            Some("/etc/opt/chrome_for_testing/policies/managed")
        } else {
            None
        },
        "probe_output": format!("fixture {version}"),
        "probe_grant": "01JAZ3X8Y4ZK7Q2M9V5N6P8R0T",
    });
    fs::write(dir.join("INSTALL_INFO"), format!("{info:#}\n"))
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    symlink(version, kind_dir.join("current"))
        .map_err(|e| format!("{}: {e}", kind_dir.display()))?;
    Ok(binary)
}

/// One entry of the committed browser manifest.
struct Pin {
    version: String,
    url: String,
    sha256: String,
    size: u64,
}

/// The committed manifest the binary embeds, relative to the
/// repository root the suite runs from.
const MANIFEST: &str = "tools/webprobe/browsers.manifest.json";

/// The newest pinned `kind` artifact for this host in the committed
/// manifest.
fn pinned_artifact(kind: &str) -> Result<Pin, String> {
    let path = Path::new(MANIFEST);
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => return Err(format!("no manifest arch for {other}")),
    };
    let entry = value["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .rfind(|e| e["kind"] == kind && e["os"] == "linux" && e["arch"] == arch)
        .ok_or_else(|| format!("the manifest pins no {kind} for linux-{arch}"))?;
    Ok(Pin {
        version: entry["version"].as_str().unwrap_or_default().to_owned(),
        url: entry["url"].as_str().unwrap_or_default().to_owned(),
        sha256: entry["sha256"].as_str().unwrap_or_default().to_owned(),
        size: entry["size"].as_u64().unwrap_or_default(),
    })
}

/// After the run: the binary the run record names, its source and its
/// launch, and the managed version's in-use lock.
pub(crate) fn check(case: &Case, arranged: &Arranged, state: &Path, problems: &mut Vec<String>) {
    let source = case.option("source");
    let launched = case.option("launched");
    let inuse = case.option("inuse");
    if let Some(path) = &arranged.trace {
        cdp_trace(case, path, problems);
    }
    relmap_asked(case, arranged, problems);
    relmap_mask(case, arranged, problems);
    if source.is_none() && launched.is_none() && inuse.is_none() {
        return;
    }
    let runs = state.join("webprobe").join("runs");
    let records: Vec<serde_json::Value> = fs::read_dir(&runs)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read(entry.path().join("run.json")).ok())
                .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
                .collect()
        })
        .unwrap_or_default();
    let [record] = records.as_slice() else {
        problems.push(format!("expected one run.json, found {}", records.len()));
        return;
    };
    let browser = &record["browser"];
    match source {
        Some("none") if browser.is_null() => {}
        Some("none") => problems.push(format!("run.json names a browser {browser}")),
        Some(want) => browser_named(browser, want, arranged, problems),
        None => {}
    }
    match launched {
        Some("yes") => launch_witnessed(record, problems),
        Some("no") if browser.is_null() || browser["launch"].is_null() => {}
        Some("no") => problems.push(format!("run.json records a launch {}", browser["launch"])),
        Some(other) => problems.push(format!("launched={other} is not yes or no")),
        None => {}
    }
    if let Some(want) = inuse {
        inuse_lock(want, arranged, browser, problems);
    }
}

/// `relmap-called=yes`: the stand-in relmap was asked as a run asks,
/// `tools path --json --library -` and one `webprobe-browsers.` request,
/// with the carried library on stdin; `relmap-called=no`: never asked.
fn relmap_asked(case: &Case, arranged: &Arranged, problems: &mut Vec<String>) {
    let Some(want) = case.option("relmap-called") else {
        return;
    };
    let Some(relmap) = &arranged.relmap else {
        problems.push("relmap-called= needs relmap=".to_owned());
        return;
    };
    let args = fs::read_to_string(&relmap.args).ok();
    match (want, args) {
        ("no", None) => {}
        ("no", Some(args)) => problems.push(format!("relmap was asked: {args:?}")),
        ("yes", None) => problems.push("relmap was never asked".to_owned()),
        ("yes", Some(args)) => {
            let words: Vec<&str> = args.lines().collect();
            let [verb, query, json, library, dash, request] = words.as_slice() else {
                problems.push(format!("relmap was asked {words:?}"));
                return;
            };
            if [*verb, *query, *json, *library, *dash]
                != ["tools", "path", "--json", "--library", "-"]
                || !request.starts_with("webprobe-browsers.")
            {
                problems.push(format!("relmap was asked {words:?}"));
            }
            match fs::read_to_string(&relmap.stdin) {
                Ok(library) if library.starts_with("// Generated by webprobe's build") => {}
                Ok(library) => problems.push(format!(
                    "relmap's stdin is not the carried library: {:?}",
                    library.lines().next()
                )),
                Err(error) => problems.push(format!("{}: {error}", relmap.stdin.display())),
            }
        }
        (other, _) => problems.push(format!("relmap-called={other} is not yes or no")),
    }
}

/// `relmap-mask=clear`: the stand-in relmap started with the default
/// signal mask. It is a tool webprobe starts before any grant exists;
/// the mask it began with is the mask webprobe handed it. The stand-in
/// reads it as its first act, in a command substitution.
fn relmap_mask(case: &Case, arranged: &Arranged, problems: &mut Vec<String>) {
    if case.option("relmap-mask") != Some("clear") {
        return;
    }
    let Some(relmap) = &arranged.relmap else {
        problems.push("relmap-mask= needs relmap=".to_owned());
        return;
    };
    let read = fs::read_to_string(&relmap.mask);
    let masks: Vec<&str> = match &read {
        Ok(held) => held.lines().collect(),
        Err(error) => {
            problems.push(format!("{}: {error}", relmap.mask.display()));
            return;
        }
    };
    if masks.is_empty() {
        problems.push("relmap recorded no signal mask".to_owned());
    }
    for mask in masks {
        if mask != "0000000000000000" {
            problems.push(format!("relmap started with a blocked mask, SigBlk {mask}"));
        }
    }
}

/// The CDP trace the stand-in recorded: `no-input` proves a refused
/// step never reached an input, DOM or node-addressed call — only the
/// launch proof and the session setup may appear.
///
/// `trace=methods` judges the trace by name instead: `trace-has=` lists
/// the lines (a method, or a method with the arguments the stand-in
/// writes beside it) that must appear, `trace-lacks=` the methods that
/// must not, each `|`-separated.
fn cdp_trace(case: &Case, path: &Path, problems: &mut Vec<String>) {
    let bytes = match fs::read_to_string(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            problems.push(format!("the CDP trace {}: {error}", path.display()));
            return;
        }
    };
    let lines: Vec<&str> = bytes.lines().filter(|line| !line.is_empty()).collect();
    if lines.is_empty() {
        problems.push("the CDP trace recorded no call".to_owned());
    }
    if case.option("trace") == Some("methods") {
        for wanted in case
            .option("trace-has")
            .unwrap_or_default()
            .split('|')
            .filter(|w| !w.is_empty())
        {
            if !lines.contains(&wanted) {
                problems.push(format!("the CDP trace lacks {wanted:?}"));
            }
        }
        for banned in case
            .option("trace-lacks")
            .unwrap_or_default()
            .split('|')
            .filter(|w| !w.is_empty())
        {
            if lines
                .iter()
                .any(|line| line.split(' ').next() == Some(banned))
            {
                problems.push(format!("the CDP trace holds {banned:?}"));
            }
        }
        return;
    }
    let touched: Vec<&str> = lines
        .iter()
        .filter(|line| {
            line.starts_with("Input.") || line.starts_with("LP.") || line.starts_with("DOM.")
        })
        .copied()
        .collect();
    if !touched.is_empty() {
        problems.push(format!(
            "the CDP trace names element-reaching calls: {touched:?}"
        ));
    }
}

fn browser_named(
    browser: &serde_json::Value,
    want: &str,
    arranged: &Arranged,
    problems: &mut Vec<String>,
) {
    if browser["source"].as_str() != Some(want) {
        problems.push(format!(
            "run.json browser.source {} (expected {want})",
            browser["source"]
        ));
    }
    let Some(expected) = &arranged.expected else {
        problems.push("the case arranged no binary to resolve".to_owned());
        return;
    };
    let real = expected.canonicalize().unwrap_or_else(|_| expected.clone());
    if browser["path"].as_str() != real.to_str() {
        problems.push(format!(
            "run.json browser.path {} (expected {})",
            browser["path"],
            real.display()
        ));
    }
    match fs::read(&real) {
        Ok(bytes) if browser["sha256"].as_str() == Some(crate::run::sha256(&bytes).as_str()) => {}
        Ok(_) => problems.push(format!(
            "run.json browser.sha256 {} is not the binary's",
            browser["sha256"]
        )),
        Err(error) => problems.push(format!("{}: {error}", real.display())),
    }
}

/// The launch ran inside the run's own grant scope.
fn launch_witnessed(record: &serde_json::Value, problems: &mut Vec<String>) {
    let launch = &record["browser"]["launch"];
    let scope = record["grant"]["cgroup_path"].as_str();
    if launch["witnessed"].as_bool() != Some(true) {
        problems.push(format!("run.json launch {launch} is not witnessed"));
    }
    if scope.is_none() || launch["cgroup"].as_str() != scope {
        problems.push(format!(
            "run.json launch cgroup {} is not the grant scope {scope:?}",
            launch["cgroup"]
        ));
    }
    if !launch["pid"].is_u64() {
        problems.push(format!("run.json launch pid {}", launch["pid"]));
    }
}

/// `inuse=free`: the managed version's lock exists beside it and no
/// one holds it once the run is over. `inuse=none`: an override takes
/// no lock, so none exists.
fn inuse_lock(
    want: &str,
    arranged: &Arranged,
    browser: &serde_json::Value,
    problems: &mut Vec<String>,
) {
    let existing: Vec<PathBuf> = arranged
        .install
        .iter()
        .flat_map(|root| ["chromium", "lightpanda"].map(|kind| root.join(kind)))
        .filter_map(|dir| fs::read_dir(dir).ok())
        .flat_map(|entries| entries.filter_map(Result::ok).map(|entry| entry.path()))
        .filter(|path| path.to_string_lossy().ends_with(INUSE_SUFFIX))
        // A served build's lock is its entry's hold file.
        .chain(
            arranged
                .relmap
                .iter()
                .map(|relmap| relmap.hold.clone())
                .filter(|hold| browser["inuse_lock"].as_str() == hold.to_str()),
        )
        .collect();
    match want {
        "none" => {
            if !existing.is_empty() || !browser["inuse_lock"].is_null() {
                problems.push(format!("an in-use lock was taken: {existing:?}"));
            }
        }
        "free" => {
            let [path] = existing.as_slice() else {
                problems.push(format!("expected one in-use lock, found {existing:?}"));
                return;
            };
            if browser["inuse_lock"].as_str() != path.to_str() {
                problems.push(format!(
                    "run.json browser.inuse_lock {} is not {}",
                    browser["inuse_lock"],
                    path.display()
                ));
            }
            match exclusive(path) {
                Ok(true) => {}
                Ok(false) => problems.push(format!("{} is still held", path.display())),
                Err(why) => problems.push(why),
            }
        }
        other => problems.push(format!("inuse={other} is not free or none")),
    }
}

/// Create and hold `path` exclusively.
fn hold_exclusive(path: &Path) -> Result<fs::File, String> {
    use std::os::unix::io::AsRawFd;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: a valid open descriptor and constant operations.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "flock {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

/// Whether `path` can be taken exclusively now.
fn exclusive(path: &Path) -> Result<bool, String> {
    use std::os::unix::io::AsRawFd;
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: a valid open descriptor and constant operations.
    let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    Ok(taken)
}

fn make_dir(path: &Path) -> Result<(), String> {
    crate::run::make_dir(path)
}

fn copy_exec(from: &Path, to: &Path, executable: bool) -> Result<(), String> {
    fs::copy(from, to).map_err(|e| format!("{} -> {}: {e}", from.display(), to.display()))?;
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(to, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", to.display()))
}
