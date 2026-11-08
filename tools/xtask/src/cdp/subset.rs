//! The protocol subset: the one definition of which domains, commands,
//! events and types are vendored, its extraction from upstream, and the
//! check that the vendored files hold exactly that.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

pub(super) const BROWSER: &str = "browser_protocol.json";
pub(super) const JS: &str = "js_protocol.json";
pub(super) const LIGHTPANDA: &str = "lightpanda.json";
/// The vendored files, in the order they are read.
pub(super) const FILES: [&str; 3] = [BROWSER, JS, LIGHTPANDA];

/// An upstream protocol file at the pinned devtools-protocol commit.
pub(super) struct Upstream {
    pub(super) file: &'static str,
    pub(super) url: &'static str,
    pub(super) sha256: &'static str,
}

pub(super) const UPSTREAM: &[Upstream] = &[
    Upstream {
        file: BROWSER,
        url: "https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/8b7f1d955017db8633ecae04cdfa194f731c9eff/json/browser_protocol.json",
        sha256: "d489df1f09c3370368ab974d78daa801af09da4f3859941925382c80e74a1d61",
    },
    Upstream {
        file: JS,
        url: "https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/8b7f1d955017db8633ecae04cdfa194f731c9eff/json/js_protocol.json",
        sha256: "a149807d24d43d462bc6f07368d3e54fb690e9170d801d8cccbd646565c42d2f",
    },
];

/// One vendored domain. Its types are the `$ref` closure of its
/// commands and events, plus `types` for a domain vendored for its
/// types alone.
pub(super) struct Domain {
    pub(super) file: &'static str,
    pub(super) name: &'static str,
    commands: &'static [&'static str],
    events: &'static [&'static str],
    types: &'static [&'static str],
}

const fn domain(
    file: &'static str,
    name: &'static str,
    commands: &'static [&'static str],
    events: &'static [&'static str],
) -> Domain {
    Domain {
        file,
        name,
        commands,
        events,
        types: &[],
    }
}

/// What the driver uses of the protocol, and nothing more.
pub(super) const SUBSET: &[Domain] = &[
    domain(
        BROWSER,
        "Target",
        &[
            "createTarget",
            "attachToTarget",
            "closeTarget",
            "createBrowserContext",
            "disposeBrowserContext",
            "setAutoAttach",
            "setDiscoverTargets",
            "getTargets",
        ],
        &[
            "attachedToTarget",
            "detachedFromTarget",
            "targetCreated",
            "targetDestroyed",
            "targetInfoChanged",
        ],
    ),
    domain(
        BROWSER,
        "Browser",
        &["getVersion", "close", "setDownloadBehavior"],
        &["downloadWillBegin", "downloadProgress"],
    ),
    domain(
        BROWSER,
        "Page",
        &[
            "enable",
            "navigate",
            "reload",
            "getNavigationHistory",
            "navigateToHistoryEntry",
            "addScriptToEvaluateOnNewDocument",
            "removeScriptToEvaluateOnNewDocument",
            "captureScreenshot",
            "getLayoutMetrics",
            "getFrameTree",
            "setLifecycleEventsEnabled",
            "createIsolatedWorld",
            "handleJavaScriptDialog",
            "close",
        ],
        &[
            "loadEventFired",
            "domContentEventFired",
            "lifecycleEvent",
            "frameNavigated",
            "navigatedWithinDocument",
            "frameStartedLoading",
            "frameStoppedLoading",
            "javascriptDialogOpening",
        ],
    ),
    domain(
        JS,
        "Runtime",
        &[
            "enable",
            "evaluate",
            "callFunctionOn",
            "releaseObject",
            "getProperties",
            "addBinding",
        ],
        &[
            "consoleAPICalled",
            "exceptionThrown",
            "executionContextCreated",
            "executionContextDestroyed",
            "executionContextsCleared",
            "bindingCalled",
        ],
    ),
    domain(
        BROWSER,
        "DOM",
        &[
            "enable",
            "getDocument",
            "querySelector",
            "querySelectorAll",
            "resolveNode",
            "describeNode",
            "requestNode",
            "getBoxModel",
            "getContentQuads",
            "scrollIntoViewIfNeeded",
            "setFileInputFiles",
            "getOuterHTML",
            "focus",
            "getFrameOwner",
        ],
        &["documentUpdated"],
    ),
    domain(
        BROWSER,
        "Input",
        &[
            "dispatchMouseEvent",
            "dispatchKeyEvent",
            "insertText",
            "dispatchTouchEvent",
        ],
        &[],
    ),
    domain(
        BROWSER,
        "Network",
        &[
            "enable",
            "disable",
            "setExtraHTTPHeaders",
            "setCookie",
            "setCookies",
            "getCookies",
            "deleteCookies",
            "clearBrowserCookies",
            "getResponseBody",
            "setBypassServiceWorker",
            "setCacheDisabled",
        ],
        &[
            "requestWillBeSent",
            "responseReceived",
            "loadingFinished",
            "loadingFailed",
        ],
    ),
    domain(
        BROWSER,
        "Fetch",
        &[
            "enable",
            "disable",
            "continueRequest",
            "failRequest",
            "fulfillRequest",
        ],
        &["requestPaused"],
    ),
    domain(
        BROWSER,
        "Storage",
        &["getCookies", "setCookies", "clearCookies"],
        &[],
    ),
    domain(
        BROWSER,
        "Emulation",
        &[
            "setDeviceMetricsOverride",
            "clearDeviceMetricsOverride",
            "setTouchEmulationEnabled",
            "setEmulatedMedia",
            "setLocaleOverride",
            "setTimezoneOverride",
            "setScriptExecutionDisabled",
        ],
        &[],
    ),
    domain(BROWSER, "Security", &["setIgnoreCertificateErrors"], &[]),
    // The inspector-stylesheet channel: the driver's injected sheets
    // (text zoom, the screenshot animation freeze) ride it — browser
    // applied, never page script, so CSP cannot refuse them.
    domain(
        BROWSER,
        "CSS",
        &["enable", "createStyleSheet", "setStyleSheetText"],
        &[],
    ),
    Domain {
        file: BROWSER,
        name: "Accessibility",
        commands: &[],
        events: &[],
        types: &["AXNode"],
    },
    domain(
        BROWSER,
        "ServiceWorker",
        &["enable", "disable"],
        &["workerRegistrationUpdated", "workerVersionUpdated"],
    ),
    domain(BROWSER, "Log", &["enable", "disable"], &["entryAdded"]),
    domain(LIGHTPANDA, "LP", &["clickNode", "fillNode"], &[]),
];

/// The keys a domain object may carry.
const DOMAIN_KEYS: &[&str] = &[
    "domain",
    "description",
    "experimental",
    "deprecated",
    "dependencies",
    "types",
    "commands",
    "events",
];

/// A vendored domain as read: its file, name and object.
pub(super) struct Vendored<'a> {
    pub(super) file: &'a str,
    pub(super) name: &'a str,
    pub(super) object: &'a Map<String, Value>,
}

impl Vendored<'_> {
    pub(super) fn list(&self, key: &str) -> &[Value] {
        self.object
            .get(key)
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

fn spec(name: &str) -> Option<&'static Domain> {
    SUBSET.iter().find(|domain| domain.name == name)
}

/// Check that the vendored files hold exactly the subset: every domain
/// known and in its file, every command, event and type listed or in
/// the closure, every `$ref` resolved.
pub(super) fn validate<'a>(
    files: &'a [(&'a str, Value)],
) -> Result<Vec<Vendored<'a>>, Vec<String>> {
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    let mut domains = Vec::new();
    for (file, doc) in files {
        let Some(list) = doc.get("domains").and_then(Value::as_array) else {
            findings.push(format!("cdp: {file} has no `domains` array"));
            continue;
        };
        for entry in list {
            let Some(object) = entry.as_object() else {
                findings.push(format!("cdp: {file} has a domain that is not an object"));
                continue;
            };
            let Some(name) = object.get("domain").and_then(Value::as_str) else {
                findings.push(format!("cdp: {file} has a domain without a name"));
                continue;
            };
            match spec(name) {
                Some(spec) if spec.file == *file => {}
                Some(spec) => {
                    findings.push(format!(
                        "cdp: domain `{name}` in {file} belongs in {}",
                        spec.file
                    ));
                    continue;
                }
                None => {
                    findings.push(format!("cdp: unknown domain `{name}` in {file}"));
                    continue;
                }
            }
            if !seen.insert(name) {
                findings.push(format!("cdp: domain `{name}` is vendored twice"));
                continue;
            }
            for key in object.keys() {
                if !DOMAIN_KEYS.contains(&key.as_str()) {
                    findings.push(format!("cdp: domain `{name}` has an unknown key `{key}`"));
                }
            }
            for dependency in object
                .get("dependencies")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
            {
                if dependency.as_str().and_then(spec).is_none() {
                    findings.push(format!(
                        "cdp: domain `{name}` depends on {dependency}, which is not vendored"
                    ));
                }
            }
            domains.push(Vendored { file, name, object });
        }
    }
    for spec in SUBSET {
        if !seen.contains(spec.name) {
            findings.push(format!(
                "cdp: domain `{}` is missing from {}",
                spec.name, spec.file
            ));
        }
    }

    let mut index: BTreeMap<String, (&str, &Value)> = BTreeMap::new();
    let mut starts: Vec<(&str, &Value)> = Vec::new();
    for domain in &domains {
        let Some(spec) = spec(domain.name) else {
            continue;
        };
        for (kind, allowed) in [("command", spec.commands), ("event", spec.events)] {
            let key = if kind == "command" {
                "commands"
            } else {
                "events"
            };
            let entries = domain.list(key);
            let mut names = BTreeSet::new();
            for entry in entries {
                let Some(name) = entry.get("name").and_then(Value::as_str) else {
                    findings.push(format!("cdp: a {kind} of `{}` has no name", domain.name));
                    continue;
                };
                if !names.insert(name) {
                    findings.push(format!("cdp: duplicate {kind} `{}.{name}`", domain.name));
                }
                if allowed.contains(&name) {
                    starts.push((domain.name, entry));
                } else {
                    findings.push(format!(
                        "cdp: unlisted {kind} `{}.{name}` in {}",
                        domain.name, domain.file
                    ));
                }
            }
            for name in allowed {
                if !names.contains(name) {
                    findings.push(format!(
                        "cdp: listed {kind} `{}.{name}` is missing from {}",
                        domain.name, domain.file
                    ));
                }
            }
        }
        for entry in domain.list("types") {
            let Some(id) = entry.get("id").and_then(Value::as_str) else {
                findings.push(format!("cdp: a type of `{}` has no id", domain.name));
                continue;
            };
            let key = format!("{}.{id}", domain.name);
            if index.insert(key.clone(), (domain.name, entry)).is_some() {
                findings.push(format!("cdp: duplicate type `{key}`"));
            }
        }
    }
    let mut seeds = Vec::new();
    for spec in SUBSET {
        for id in spec.types {
            let key = format!("{}.{id}", spec.name);
            if index.contains_key(&key) {
                seeds.push(key);
            } else {
                findings.push(format!(
                    "cdp: listed type `{key}` is missing from {}",
                    spec.file
                ));
            }
        }
    }
    let (closure, breaks) = close(&starts, seeds, &index);
    findings.extend(breaks);
    for (key, (domain, _)) in &index {
        if !closure.contains(key) {
            let file = spec(domain).map_or("?", |spec| spec.file);
            findings.push(format!("cdp: unlisted type `{key}` in {file}"));
        }
    }
    if findings.is_empty() {
        Ok(domains)
    } else {
        Err(findings)
    }
}

/// The full key of a `$ref` written inside `domain`.
pub(super) fn ref_key(domain: &str, reference: &str) -> String {
    if reference.contains('.') {
        reference.to_owned()
    } else {
        format!("{domain}.{reference}")
    }
}

fn refs(value: &Value, domain: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                out.push(ref_key(domain, reference));
            }
            for inner in object.values() {
                refs(inner, domain, out);
            }
        }
        Value::Array(items) => {
            for inner in items {
                refs(inner, domain, out);
            }
        }
        _ => {}
    }
}

/// The seed types and every type they or the starts reach through
/// `$ref`, and a finding for each reference the index cannot resolve.
fn close(
    starts: &[(&str, &Value)],
    seeds: Vec<String>,
    index: &BTreeMap<String, (&str, &Value)>,
) -> (BTreeSet<String>, Vec<String>) {
    let mut pending = seeds;
    for (domain, value) in starts {
        refs(value, domain, &mut pending);
    }
    let mut reached = BTreeSet::new();
    let mut breaks = BTreeSet::new();
    while let Some(key) = pending.pop() {
        if reached.contains(&key) || breaks.contains(&key) {
            continue;
        }
        match index.get(&key) {
            Some((domain, value)) => {
                refs(value, domain, &mut pending);
                reached.insert(key);
            }
            None => {
                breaks.insert(key);
            }
        }
    }
    let findings = breaks
        .into_iter()
        .map(|key| format!("cdp: closure break: `{key}` is referenced but not vendored"))
        .collect();
    (reached, findings)
}

/// Extract the subset from the upstream files. `lightpanda` is the
/// hand-authored file, whose references join the closure.
pub(super) fn extract(
    upstream: &[(&str, Value)],
    lightpanda: &Value,
) -> Result<Vec<(&'static str, Value)>, Vec<String>> {
    let mut findings = Vec::new();
    let mut index: BTreeMap<String, (&str, &Value)> = BTreeMap::new();
    let mut objects: BTreeMap<&str, &Map<String, Value>> = BTreeMap::new();
    for (file, doc) in upstream {
        let Some(list) = doc.get("domains").and_then(Value::as_array) else {
            findings.push(format!("cdp: upstream {file} has no `domains` array"));
            continue;
        };
        for object in list.iter().filter_map(Value::as_object) {
            let Some(name) = object.get("domain").and_then(Value::as_str) else {
                continue;
            };
            if spec(name).is_some_and(|spec| spec.file == *file) {
                objects.insert(name, object);
            }
            for entry in object
                .get("types")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
            {
                if let Some(id) = entry.get("id").and_then(Value::as_str) {
                    index.insert(format!("{name}.{id}"), (name, entry));
                }
            }
        }
    }
    let mut starts: Vec<(&str, &Value)> = Vec::new();
    let mut seeds = Vec::new();
    if let Some(list) = lightpanda.get("domains").and_then(Value::as_array) {
        for object in list.iter().filter_map(Value::as_object) {
            if let Some(name) = object.get("domain").and_then(Value::as_str) {
                for entry in object
                    .get("commands")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice)
                {
                    starts.push((name, entry));
                }
            }
        }
    }
    for spec in SUBSET.iter().filter(|spec| spec.file != LIGHTPANDA) {
        let Some(object) = objects.get(spec.name) else {
            findings.push(format!(
                "cdp: domain `{}` is absent from upstream {}",
                spec.name, spec.file
            ));
            continue;
        };
        for (key, allowed) in [("commands", spec.commands), ("events", spec.events)] {
            let entries = object
                .get(key)
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            for name in allowed {
                match entries
                    .iter()
                    .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))
                {
                    Some(entry) => starts.push((spec.name, entry)),
                    None => findings.push(format!(
                        "cdp: listed `{}.{name}` is absent from upstream {}",
                        spec.name, spec.file
                    )),
                }
            }
        }
        for id in spec.types {
            let key = format!("{}.{id}", spec.name);
            if index.contains_key(&key) {
                seeds.push(key);
            } else {
                findings.push(format!(
                    "cdp: listed type `{key}` is absent from upstream {}",
                    spec.file
                ));
            }
        }
    }
    let (closure, breaks) = close(&starts, seeds, &index);
    findings.extend(breaks);
    for key in &closure {
        let domain = key.split('.').next().unwrap_or_default();
        if spec(domain).is_none() {
            findings.push(format!(
                "cdp: the closure leaves the vendored domains at `{key}`; trim the command that needs it"
            ));
        }
    }
    if !findings.is_empty() {
        return Err(findings);
    }

    let mut out = Vec::new();
    for source in UPSTREAM {
        let Some((_, doc)) = upstream.iter().find(|(file, _)| *file == source.file) else {
            return Err(vec![format!("cdp: upstream {} was not read", source.file)]);
        };
        let Some(top) = doc.as_object() else {
            return Err(vec![format!(
                "cdp: upstream {} is not an object",
                source.file
            )]);
        };
        let mut written = Map::new();
        for (key, value) in top {
            if key != "domains" {
                written.insert(key.clone(), value.clone());
                continue;
            }
            let domains = value
                .as_array()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|object| {
                    let name = object.get("domain").and_then(Value::as_str)?;
                    let spec = spec(name).filter(|spec| spec.file == source.file)?;
                    Some(Value::Object(trim(spec, object, &closure)))
                })
                .collect();
            written.insert(key.clone(), Value::Array(domains));
        }
        out.push((source.file, Value::Object(written)));
    }
    Ok(out)
}

/// A domain object cut to the subset, keys in upstream order; an array
/// left empty is dropped.
fn trim(
    spec: &Domain,
    object: &Map<String, Value>,
    closure: &BTreeSet<String>,
) -> Map<String, Value> {
    let mut out = Map::new();
    for (key, value) in object {
        let entries = value.as_array().map_or(&[][..], Vec::as_slice);
        let kept: Option<Vec<Value>> = match key.as_str() {
            "dependencies" => Some(
                entries
                    .iter()
                    .filter(|name| name.as_str().and_then(self::spec).is_some())
                    .cloned()
                    .collect(),
            ),
            "types" => Some(
                entries
                    .iter()
                    .filter(|entry| {
                        entry
                            .get("id")
                            .and_then(Value::as_str)
                            .is_some_and(|id| closure.contains(&format!("{}.{id}", spec.name)))
                    })
                    .cloned()
                    .collect(),
            ),
            "commands" | "events" => {
                let allowed = if key == "commands" {
                    spec.commands
                } else {
                    spec.events
                };
                Some(
                    entries
                        .iter()
                        .filter(|entry| {
                            entry
                                .get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|name| allowed.contains(&name))
                        })
                        .cloned()
                        .collect(),
                )
            }
            _ => None,
        };
        match kept {
            Some(kept) if kept.is_empty() => {}
            Some(kept) => {
                out.insert(key.clone(), Value::Array(kept));
            }
            None => {
                out.insert(key.clone(), value.clone());
            }
        }
    }
    out
}
