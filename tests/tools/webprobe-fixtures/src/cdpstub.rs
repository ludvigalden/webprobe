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
const LIGHT_VERSION: &str = "1.0.4";

/// Run the stand-in; `args` are the browser argv after the mode word.
/// A `--webprobe-fixture-trace=<path>` argument names the file every
/// received CDP method is appended to — an argument because the
/// launcher clears the child's environment.
pub fn main(mode: &str, args: &[String]) -> ExitCode {
    let mut trace: Option<std::path::PathBuf> = None;
    let mut net: Option<String> = None;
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
            true
        })
        .cloned()
        .collect();
    let trace = trace;
    let net = net;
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
        chromium_serve(&args, trace.as_deref(), net.as_deref())
    } else {
        light_serve(&args, trace.as_deref(), net.as_deref())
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
fn chromium_serve(args: &[String], trace: Option<&Path>, net: Option<&str>) -> Result<(), String> {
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
    answer(&listener, trace, net)
}

/// Lightpanda: serve the given port, one websocket client at a time,
/// until the process is stopped.
fn light_serve(args: &[String], trace: Option<&Path>, net: Option<&str>) -> Result<(), String> {
    let mut port = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "serve" => {}
            "--host" => {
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
        answer(&listener, trace, net)?;
    }
}

fn bind(address: (Ipv4Addr, u16)) -> Result<TcpListener, String> {
    TcpListener::bind(SocketAddr::from(address)).map_err(|e| format!("bind {address:?}: {e}"))
}

/// Answer one accepted stream until the client closes: the version,
/// target and session commands with fixed payloads, everything else
/// with an empty result, and `Browser.close` by exiting once answered.
/// Each method received is appended to the trace file, when one was
/// given.
fn answer(listener: &TcpListener, trace: Option<&Path>, net: Option<&str>) -> Result<(), String> {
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
                    let _ = writeln!(file, "{method}");
                }
                let result = match method.as_str() {
                    "Browser.getVersion" => json!({
                        "protocolVersion": "1.3",
                        "product": "Fixture/1.0",
                        "revision": "@fixture",
                        "userAgent": "fixture"
                    }),
                    "Target.createBrowserContext" => {
                        json!({ "browserContextId": "fixture-context-1" })
                    }
                    "Target.createTarget" => json!({ "targetId": "fixture-target-1" }),
                    "Target.attachToTarget" => json!({ "sessionId": "fixture-session-1" }),
                    _ => json!({}),
                };
                let reply = json!({ "id": id, "result": result });
                socket
                    .send(Message::text(reply.to_string()))
                    .map_err(|e| format!("the reply: {e}"))?;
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
    match mode {
        // Five counted requests, one failed, 3300 bytes in: a data URL
        // ignored, userinfo and query dropped from an origin, a
        // redirect hop counted, a default port dropped, an IPv6 host
        // bracketed.
        "mixed" => vec![
            sent("r1", "GET", "https://cdn.example.test/a.js", None),
            finished("r1", 1000),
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
