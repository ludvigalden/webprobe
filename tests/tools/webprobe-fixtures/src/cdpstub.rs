//! The CDP stand-in browsers the `run` cases launch: a websocket
//! server on loopback answering `Browser.getVersion`, run as
//! `webprobe-fixtures __cdpstub <mode>`. It answers only inside a
//! grant scope.

use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;

use serde_json::{Value, json};
use tungstenite::{Message, accept};

/// The identity the light stand-in answers `--version` with: the one
/// verified light version, the managed default.
const LIGHT_VERSION: &str = "1.0.7";

/// Run the stand-in; `args` are the browser argv after the mode word.
/// A `--webprobe-fixture-trace=<path>` argument names the file every
/// received CDP method is appended to — an argument because the
/// launcher clears the child's environment.
pub fn main(mode: &str, args: &[String]) -> ExitCode {
    let mut trace: Option<std::path::PathBuf> = None;
    let mut net: Option<String> = None;
    let mut pages: Option<String> = None;
    let args: Vec<String> = args
        .iter()
        .filter(|arg| {
            if let Some(path) = arg.strip_prefix("--webprobe-fixture-trace=") {
                trace = Some(std::path::PathBuf::from(path));
                return false;
            }
            if let Some(mode) = arg.strip_prefix("--webprobe-fixture-net=") {
                net = Some(mode.to_owned());
                return false;
            }
            if let Some(site) = arg.strip_prefix("--webprobe-fixture-pages=") {
                pages = Some(site.to_owned());
                return false;
            }
            true
        })
        .cloned()
        .collect();
    let trace = trace;
    let net = net;
    if let Some(site) = pages.as_deref()
        && site != "catalog"
    {
        eprintln!("__cdpstub: unknown page set {site:?}");
        return ExitCode::from(2);
    }
    if let Err(why) = scoped() {
        eprintln!("{why}");
        return ExitCode::from(9);
    }
    let chromium = match mode {
        "chromium" => true,
        // The chromium launch shape answering the light version line:
        // the plan/driver skew a full-declared run can be fed.
        "chromium-light" => true,
        "lightpanda" => false,
        other => {
            eprintln!("__cdpstub: unknown mode {other:?}");
            return ExitCode::from(2);
        }
    };
    // The version form answers the line the identity reads; the skew
    // mode names the verified light version as a chromium would.
    if args
        .iter()
        .any(|arg| arg == "--version" || (!chromium && arg == "version"))
    {
        let light_line = mode == "chromium-light";
        println!(
            "{}",
            match (chromium, light_line) {
                (_, true) => format!("lightpanda {LIGHT_VERSION}"),
                (true, _) => "Fixture Chromium stand-in".to_owned(),
                _ => format!("lightpanda {LIGHT_VERSION}"),
            }
        );
        return ExitCode::SUCCESS;
    }
    let result = if chromium {
        chromium_serve(&args, trace.as_deref(), net.as_deref(), pages.as_deref())
    } else {
        light_serve(&args, trace.as_deref(), net.as_deref(), pages.as_deref())
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::from(3)
        }
    }
}

/// The grant-scope guard the shell stand-ins carry too.
fn scoped() -> Result<(), String> {
    let cgroup =
        std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("cgroup: {e}"))?;
    // `0::PATH` on cgroup v2; `ID:CONTROLLERS:PATH` per hierarchy on a
    // v1 host, where the scope lives in the controllers' trees.
    match cgroup.lines().any(|l| {
        l.splitn(3, ':')
            .nth(2)
            .is_some_and(|path| path.contains("/webprobe.slice/") && path.ends_with(".scope"))
    }) {
        true => Ok(()),
        false => Err("unscoped".to_owned()),
    }
}

/// Chromium: bind an ephemeral loopback port, name it in the
/// user-data-dir's `DevToolsActivePort`, and serve one websocket
/// client.
fn chromium_serve(
    args: &[String],
    trace: Option<&Path>,
    net: Option<&str>,
    pages: Option<&str>,
) -> Result<(), String> {
    let dir = args
        .iter()
        .find_map(|arg| arg.strip_prefix("--user-data-dir="))
        .ok_or_else(|| "no --user-data-dir".to_owned())?;
    let dir = Path::new(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let listener = bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("the port: {e}"))?
        .port();
    let file = dir.join("DevToolsActivePort");
    // Written whole under a sibling name, then renamed into place, so a
    // reader never sees a partial file.
    let temp = dir.join("DevToolsActivePort.tmp");
    std::fs::write(
        &temp,
        format!("{port}\n/devtools/browser/00000000-0000-0000-0000-000000000000"),
    )
    .map_err(|e| format!("{}: {e}", temp.display()))?;
    std::fs::rename(&temp, &file).map_err(|e| format!("{}: {e}", file.display()))?;
    answer(&listener, trace, net, pages)
}

/// Lightpanda: serve the given port, one websocket client at a time,
/// until the process is stopped.
fn light_serve(
    args: &[String],
    trace: Option<&Path>,
    net: Option<&str>,
    pages: Option<&str>,
) -> Result<(), String> {
    let mut port = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            // The 1.0.7 serve flags a verified launch passes.
            "serve" | "--cdp-allow-timezone-override" => {}
            "--host" | "--http-timeout" | "--load-resources" => {
                let _ = words.next();
            }
            "--port" => {
                port = words.next().and_then(|value| value.parse::<u16>().ok());
            }
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }
    let port = port.ok_or_else(|| "no --port".to_owned())?;
    let listener = bind((Ipv4Addr::LOCALHOST, port))?;
    loop {
        answer(&listener, trace, net, pages)?;
    }
}

fn bind(address: (Ipv4Addr, u16)) -> Result<TcpListener, String> {
    TcpListener::bind(SocketAddr::from(address)).map_err(|e| format!("bind {address:?}: {e}"))
}

/// The cookie whose value delays the stand-in's `Network.getCookies`
/// answer by that many milliseconds.
const DELAY_COOKIE: &str = "cdpstub-delay-ms";

/// The stand-in's browser model, as far as a session's `reset` and its
/// jar need one: every created context and target numbered, each
/// target's context remembered, each attached session's target, and a
/// cookie jar per context, so a disposed context takes its cookies
/// with it as a browser's does. The first target and session keep the
/// fixed `-1` names every earlier case was recorded against.
#[derive(Default)]
struct Model {
    contexts: u64,
    targets: u64,
    sessions: u64,
    /// Target id to its context id (`""` for the browser's default).
    target_context: std::collections::BTreeMap<String, String>,
    /// Session id to its target id.
    session_target: std::collections::BTreeMap<String, String>,
    /// Context id to its cookies, each `{name, value, domain, path}`.
    jars: std::collections::BTreeMap<String, Vec<Value>>,
}

impl Model {
    /// The context the call's session addresses.
    fn context_of(&self, request: &Value) -> String {
        request
            .get("sessionId")
            .and_then(Value::as_str)
            .and_then(|session| self.session_target.get(session))
            .and_then(|target| self.target_context.get(target))
            .cloned()
            .unwrap_or_default()
    }

    /// The answer to one method the model keeps state for, or `None`
    /// for every other method.
    fn answer(&mut self, method: &str, request: &Value) -> Option<Value> {
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let text = |key: &str| params.get(key).and_then(Value::as_str).map(str::to_owned);
        Some(match method {
            "Target.createBrowserContext" => {
                self.contexts += 1;
                let id = format!("fixture-context-{}", self.contexts);
                self.jars.insert(id.clone(), Vec::new());
                json!({ "browserContextId": id })
            }
            "Target.disposeBrowserContext" => {
                if let Some(id) = text("browserContextId") {
                    self.jars.remove(&id);
                }
                json!({})
            }
            "Target.createTarget" => {
                self.targets += 1;
                let id = format!("fixture-target-{}", self.targets);
                self.target_context
                    .insert(id.clone(), text("browserContextId").unwrap_or_default());
                json!({ "targetId": id })
            }
            "Target.attachToTarget" => {
                self.sessions += 1;
                let id = format!("fixture-session-{}", self.sessions);
                self.session_target
                    .insert(id.clone(), text("targetId").unwrap_or_default());
                json!({ "sessionId": id })
            }
            // The browser's own session, which follows the workers.
            "Target.attachToBrowserTarget" => {
                self.sessions += 1;
                json!({ "sessionId": format!("fixture-session-{}", self.sessions) })
            }
            "Network.setCookie" => {
                let context = self.context_of(request);
                let domain = text("domain").or_else(|| {
                    text("url").and_then(|url| {
                        let rest = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
                        rest.split(['/', ':']).next().map(str::to_owned)
                    })
                });
                let cookie = json!({
                    "name": text("name").unwrap_or_default(),
                    "value": text("value").unwrap_or_default(),
                    "domain": domain.unwrap_or_default(),
                    "path": text("path").unwrap_or_else(|| "/".to_owned()),
                    "secure": params.get("secure").and_then(Value::as_bool).unwrap_or(false),
                    "httpOnly": params.get("httpOnly").and_then(Value::as_bool).unwrap_or(false),
                    "session": true,
                });
                let jar = self.jars.entry(context).or_default();
                jar.retain(|held| held.get("name") != cookie.get("name"));
                jar.push(cookie);
                json!({ "success": true })
            }
            "Network.getCookies" => {
                let context = self.context_of(request);
                let jar = self.jars.get(&context).cloned().unwrap_or_default();
                // A cookie named `cdpstub-delay-ms` makes the read answer
                // that late: a step no boundary can cut short, for the
                // cases that pin a deadline passing inside the last step.
                let delay = jar
                    .iter()
                    .find(|cookie| cookie.get("name").and_then(Value::as_str) == Some(DELAY_COOKIE))
                    .and_then(|cookie| cookie.get("value").and_then(Value::as_str))
                    .and_then(|value| value.parse::<u64>().ok());
                if let Some(ms) = delay {
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                }
                json!({ "cookies": jar })
            }
            "Network.clearBrowserCookies" => {
                let context = self.context_of(request);
                self.jars.remove(&context);
                json!({})
            }
            _ => return None,
        })
    }
}

/// Answer one accepted stream until the client closes: the version
/// command with a fixed payload, the target, context and cookie
/// commands from the [`Model`], everything else with an empty result,
/// and `Browser.close` by exiting once answered. Each method received
/// is appended to the trace file, when one was given.
fn answer(
    listener: &TcpListener,
    trace: Option<&Path>,
    net: Option<&str>,
    pages: Option<&str>,
) -> Result<(), String> {
    let (stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    stream
        .set_nonblocking(false)
        .map_err(|e| format!("the stream: {e}"))?;
    let mut socket = accept(stream).map_err(|e| format!("the handshake: {e}"))?;
    let mut trace_file = trace.map(|path| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))
    });
    if let Some(Err(why)) = &trace_file {
        return Err(why.clone());
    }
    let mut traffic_sent = false;
    let mut model = Model::default();
    let mut catalog = pages.map(|_| Catalog::default());
    loop {
        match socket.read() {
            Ok(Message::Text(text)) => {
                let parsed: Option<Value> = serde_json::from_str(text.as_str()).ok();
                let Some(id) = parsed.as_ref().and_then(|value| value.get("id").cloned()) else {
                    continue;
                };
                let method = parsed
                    .as_ref()
                    .and_then(|value| value.get("method").and_then(Value::as_str))
                    .unwrap_or_default()
                    .to_owned();
                if let Some(Ok(file)) = trace_file.as_mut() {
                    // The trace names methods; two calls also carry the
                    // arguments the declared opt-ins are judged by, none
                    // of them a credential: the identity sent, and whether
                    // the Fetch domain handles auth challenges.
                    let params = parsed.as_ref().and_then(|value| value.get("params"));
                    let argument = |key: &str| {
                        params
                            .and_then(|params| params.get(key))
                            .map(|value| {
                                value
                                    .as_str()
                                    .map_or_else(|| value.to_string(), str::to_owned)
                            })
                            .unwrap_or_default()
                    };
                    let _ = match method.as_str() {
                        "Emulation.setUserAgentOverride" => writeln!(
                            file,
                            "{method} ua={} lang={}",
                            argument("userAgent"),
                            argument("acceptLanguage")
                        ),
                        "Fetch.enable" => {
                            writeln!(file, "{method} auth={}", argument("handleAuthRequests"))
                        }
                        _ => writeln!(file, "{method}"),
                    };
                }
                let modelled = parsed
                    .as_ref()
                    .and_then(|request| model.answer(&method, request));
                // The paginated catalog, when the case serves one: its
                // answers come first, and the events a navigation raises
                // follow the reply.
                let paged = match (catalog.as_mut(), parsed.as_ref()) {
                    (Some(catalog), Some(request)) => catalog.answer(&method, request),
                    _ => None,
                };
                let (paged, events) = match paged {
                    Some((answer, events)) => (Some(answer), events),
                    None => (None, Vec::new()),
                };
                let result = match (method.as_str(), paged.or(modelled)) {
                    (_, Some(answer)) => answer,
                    ("Browser.getVersion", None) => json!({
                        "protocolVersion": "1.3",
                        "product": "Fixture/1.0",
                        "revision": "@fixture",
                        "userAgent": "fixture"
                    }),
                    // The driver's own world: every page here has the one.
                    ("Page.createIsolatedWorld", None) => json!({ "executionContextId": 7 }),
                    _ => json!({}),
                };
                let reply = json!({ "id": id, "result": result });
                socket
                    .send(Message::text(reply.to_string()))
                    .map_err(|e| format!("the reply: {e}"))?;
                for event in events {
                    socket
                        .send(Message::text(event.to_string()))
                        .map_err(|e| format!("the page event: {e}"))?;
                }
                // Synthetic page traffic, sent once, right behind the
                // first `Network.enable` answer: every later answer
                // reaches the client after it.
                if method == "Network.enable"
                    && !traffic_sent
                    && let Some(mode) = net
                {
                    traffic_sent = true;
                    let session = parsed
                        .as_ref()
                        .and_then(|value| value.get("sessionId").and_then(Value::as_str))
                        .unwrap_or("fixture-session-1")
                        .to_owned();
                    for event in traffic(mode, &session) {
                        socket
                            .send(Message::text(event.to_string()))
                            .map_err(|e| format!("the traffic: {e}"))?;
                    }
                }
                // A browser told to close exits once it has answered, as
                // chromium does; the driver waits for that exit before it
                // signals, so a stand-in that stayed up held every
                // launched case for the driver's whole stop grace.
                if method == "Browser.close" {
                    let _ = socket.flush();
                    std::process::exit(0);
                }
            }
            Ok(Message::Close(_)) => {
                let _ = socket.close(None);
                return Ok(());
            }
            Ok(_) => {}
            Err(tungstenite::Error::Io(ref error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(format!("the stream: {error}")),
        }
    }
}

/// The CDP network events a `net=` case feeds the counter, as a page
/// would raise them in `session`.
fn traffic(mode: &str, session: &str) -> Vec<Value> {
    let event = |method: &str, params: Value| json!({ "method": method, "params": params, "sessionId": session });
    let sent = |id: &str, method: &str, url: &str, post: Option<&str>| {
        let mut request = json!({ "url": url, "method": method, "headers": { "Accept": "*/*" } });
        if let Some(post) = post {
            request["postData"] = json!(post);
        }
        event(
            "Network.requestWillBeSent",
            json!({ "requestId": id, "request": request }),
        )
    };
    let finished = |id: &str, bytes: u64| {
        event(
            "Network.loadingFinished",
            json!({ "requestId": id, "encodedDataLength": bytes }),
        )
    };
    // `mixed:N` is `mixed` with N bytes in in all (N above 2300), so a
    // case can pick a figure no other number of the run can equal.
    let (mode, total) = match mode.split_once(':') {
        Some((mode, total)) => (mode, total.parse::<u64>().unwrap_or(3300).max(2301)),
        None => (mode, 3300),
    };
    match mode {
        // Five counted requests, one failed, 3300 bytes in: a data URL
        // ignored, userinfo and query dropped from an origin, a
        // redirect hop counted, a default port dropped, an IPv6 host
        // bracketed.
        "mixed" => vec![
            sent("r1", "GET", "https://cdn.example.test/a.js", None),
            finished("r1", total - 2300),
            sent(
                "r2",
                "POST",
                &format!(
                    "https://{}:{}@shop.example.test:8443/cart?token=abc",
                    "user", "secret"
                ),
                Some("abc"),
            ),
            sent("r2", "GET", "https://shop.example.test:8443/done", None),
            finished("r2", 2000),
            sent("r3", "GET", "http://SHOP.example.test:80/", None),
            event(
                "Network.loadingFailed",
                json!({ "requestId": "r3", "errorText": "net::ERR_FAILED" }),
            ),
            sent("r4", "GET", "data:text/plain,hello", None),
            finished("r4", 5),
            sent("r5", "GET", "http://[::1]:8080/", None),
            finished("r5", 300),
        ],
        // Twenty origins of 10, 20, ... 200 bytes in: the cap keeps the
        // sixteen largest and sums the four smallest into `other`.
        "origins" => (1..=20u64)
            .flat_map(|n| {
                let id = format!("o{n}");
                [
                    sent(&id, "GET", &format!("https://o{n}.example.test/"), None),
                    finished(&id, n * 10),
                ]
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The pages of the paginated catalog the `--webprobe-fixture-pages=catalog`
/// stand-in serves: three pages of four items, a `next` link on the
/// first two only, and one item (`Widget D`) listed on two pages. The
/// stand-in has no DOM: it answers the exact script shapes the driver's
/// css floor sends (a count, a list read, an attribute read, a state
/// probe, a single-match check) from this model, a navigation lands on
/// page 1 and a node click on the `next` link turns the page, as the
/// browser's own navigation would.
#[derive(Default)]
struct Catalog {
    /// The page shown, 0-based.
    at: usize,
    navigations: u64,
}

/// Each page's items: the name and the `data-sku` of an `li.item`.
const CATALOG: [[(&str, &str); 4]; 3] = [
    [
        ("Widget A", "w-a"),
        ("Widget B", "w-b"),
        ("Widget C", "w-c"),
        ("Widget D", "w-d"),
    ],
    [
        ("Widget D", "w-d"),
        ("Widget E", "w-e"),
        ("Widget F", "w-f"),
        ("Widget G", "w-g"),
    ],
    [
        ("Widget H", "w-h"),
        ("Widget I", "w-i"),
        ("Widget J", "w-j"),
        ("Widget K", "w-k"),
    ],
];

impl Catalog {
    /// How many elements the selector matches on the page shown.
    fn matches(&self, selector: &str) -> usize {
        match selector {
            "li.item" => CATALOG[self.at].len(),
            "a.next" => usize::from(self.at + 1 < CATALOG.len()),
            other if other == format!("#page-{}", self.at + 1) => 1,
            _ => 0,
        }
    }

    /// The answer to a method this model serves, with the events that
    /// follow the reply, or `None` for every other method.
    fn answer(&mut self, method: &str, request: &Value) -> Option<(Value, Vec<Value>)> {
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let session = request.get("sessionId").cloned();
        Some(match method {
            "Page.navigate" => {
                self.at = 0;
                self.navigations += 1;
                let mut loaded = json!({
                    "method": "Page.loadEventFired",
                    "params": { "timestamp": 1.0 }
                });
                if let Some(session) = session {
                    loaded["sessionId"] = session;
                }
                (
                    json!({
                        "frameId": "fixture-frame",
                        "loaderId": format!("fixture-loader-{}", self.navigations)
                    }),
                    vec![loaded],
                )
            }
            "DOM.getDocument" => (json!({ "root": { "nodeId": 1 } }), Vec::new()),
            "DOM.requestNode" => (json!({ "nodeId": 10 }), Vec::new()),
            "LP.clickNode" => {
                // The one node a click reaches here is the `next` link.
                if self.matches("a.next") > 0 {
                    self.at += 1;
                }
                (json!({}), Vec::new())
            }
            "Runtime.evaluate" => {
                let expression = params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let script = own_script(expression);
                // An action asks for the element itself, not for a text.
                if params.get("returnByValue") == Some(&json!(false)) {
                    let found = self.matches(&selector_of(script)?) > 0;
                    let object = if found {
                        json!({ "type": "object", "objectId": "fixture-object" })
                    } else {
                        json!({ "type": "object", "subtype": "null", "value": null })
                    };
                    return Some((json!({ "result": object }), Vec::new()));
                }
                let value = self.evaluate(script)?;
                (
                    json!({ "result": { "type": "string", "value": value } }),
                    Vec::new(),
                )
            }
            _ => return None,
        })
    }

    /// One script's string answer, `None` for a shape the model does
    /// not serve.
    fn evaluate(&self, expression: &str) -> Option<String> {
        if expression.contains("fetch(location.href") {
            return Some("200".to_owned());
        }
        if expression.contains("document.readyState") {
            return Some("complete".to_owned());
        }
        if expression == "location.href" {
            return Some(format!("https://shop.example/catalog?page={}", self.at + 1));
        }
        let selector = selector_of(expression)?;
        let count = self.matches(&selector);
        let page = &CATALOG[self.at];
        // A list read: one row of cells per match, a cell per field in
        // the order the document wrote them.
        if expression.contains("out.push(row)") {
            let cells: Vec<&str> = expression.split("row.push(").skip(1).collect();
            let rows: Vec<Value> = page
                .iter()
                .take(count)
                .map(|(name, sku)| {
                    Value::Array(
                        cells
                            .iter()
                            .map(|cell| {
                                if cell.contains("'getAttribute',\"data-sku\")") {
                                    json!(sku)
                                } else {
                                    json!(name)
                                }
                            })
                            .collect(),
                    )
                })
                .collect();
            return Some(Value::Array(rows).to_string());
        }
        // The wait's state probe: the element shown, attached and visible.
        if expression.contains("amb:1") {
            return Some(
                if count == 0 {
                    json!({ "z": 1 })
                } else {
                    json!({ "a": 1, "v": 1, "en": 1, "f": 0 })
                }
                .to_string(),
            );
        }
        if expression.contains("JSON.stringify({n:l.length})") {
            return Some(json!({ "n": count }).to_string());
        }
        // An action on the one match: the markers for none, then the body.
        if expression.contains("const n=l.length;") {
            if count == 0 {
                return Some(json!({ "z": 1, "n": 0 }).to_string());
            }
            // No element of the catalog is a custom one.
            if expression.contains("const custom=") {
                return Some(json!({ "c": false }).to_string());
            }
            if expression.contains("'getAttribute',\"data-to\")") {
                return Some(json!({ "v": (self.at + 2).to_string() }).to_string());
            }
            if expression.contains("return JSON.stringify({n:n});") {
                return Some(json!({ "n": count }).to_string());
            }
        }
        None
    }
}

/// The script inside the guard the driver sends one with, which asks
/// first whether it runs in the driver's own world.
fn own_script(expression: &str) -> &str {
    let guarded = expression
        .strip_prefix("this[")
        .and_then(|rest| rest.split_once("?("));
    let Some((_, guarded)) = guarded else {
        return expression;
    };
    guarded
        .rsplit_once("\n):")
        .map_or(expression, |(script, _)| script)
}

/// The first selector a script passes to `querySelectorAll`, the JSON
/// string the driver quoted it as.
fn selector_of(expression: &str) -> Option<String> {
    let at = expression.find("querySelectorAll(")? + "querySelectorAll(".len();
    let mut stream = serde_json::Deserializer::from_str(&expression[at..]).into_iter::<String>();
    stream.next()?.ok()
}
