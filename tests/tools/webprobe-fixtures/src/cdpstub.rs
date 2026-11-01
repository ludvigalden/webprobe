//! The CDP stand-in browsers the `run` cases launch: a websocket
//! server on loopback answering `Browser.getVersion`, run as
//! `webprobe-fixtures __cdpstub <mode>`. It answers only inside a
//! grant scope.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;

use serde_json::{Value, json};
use tungstenite::{Message, accept};

/// The identity the light stand-in answers `--version` with: the one
/// verified nightly revision.
const NIGHTLY: &str = "1.0.0-nightly.6736+63665f81";

/// Run the stand-in; `args` are the browser argv after the mode word.
pub fn main(mode: &str, args: &[String]) -> ExitCode {
    if let Err(why) = scoped() {
        eprintln!("{why}");
        return ExitCode::from(9);
    }
    let chromium = match mode {
        "chromium" => true,
        "lightpanda" => false,
        other => {
            eprintln!("__cdpstub: unknown mode {other:?}");
            return ExitCode::from(2);
        }
    };
    // Chromium answers `--version`; lightpanda answers its `version`
    // subcommand.
    if args
        .iter()
        .any(|arg| arg == "--version" || (!chromium && arg == "version"))
    {
        println!(
            "{}",
            if chromium {
                "Fixture Chromium stand-in".to_owned()
            } else {
                format!("lightpanda {NIGHTLY}")
            }
        );
        return ExitCode::SUCCESS;
    }
    let result = if chromium {
        chromium_serve(args)
    } else {
        light_serve(args)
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
    match cgroup
        .lines()
        .any(|l| l.starts_with("0::") && l.contains("/webprobe.slice/") && l.ends_with(".scope"))
    {
        true => Ok(()),
        false => Err("unscoped".to_owned()),
    }
}

/// Chromium: bind an ephemeral loopback port, name it in the
/// user-data-dir's `DevToolsActivePort`, and serve one websocket
/// client.
fn chromium_serve(args: &[String]) -> Result<(), String> {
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
    std::fs::write(
        &file,
        format!("{port}\n/devtools/browser/00000000-0000-0000-0000-000000000000\n"),
    )
    .map_err(|e| format!("{}: {e}", file.display()))?;
    answer(&listener)
}

/// Lightpanda: serve the given port, one websocket client at a time,
/// until the process is stopped.
fn light_serve(args: &[String]) -> Result<(), String> {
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
        answer(&listener)?;
    }
}

fn bind(address: (Ipv4Addr, u16)) -> Result<TcpListener, String> {
    TcpListener::bind(SocketAddr::from(address)).map_err(|e| format!("bind {address:?}: {e}"))
}

/// Answer every request on one accepted stream: `Browser.getVersion`
/// with a fixed payload, anything else with an empty result, until the
/// client closes.
fn answer(listener: &TcpListener) -> Result<(), String> {
    let (stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    stream
        .set_nonblocking(false)
        .map_err(|e| format!("the stream: {e}"))?;
    let mut socket = accept(stream).map_err(|e| format!("the handshake: {e}"))?;
    loop {
        match socket.read() {
            Ok(Message::Text(text)) => {
                let parsed: Option<Value> = serde_json::from_str(text.as_str()).ok();
                let Some(id) = parsed.as_ref().and_then(|value| value.get("id").cloned()) else {
                    continue;
                };
                let result = match parsed
                    .as_ref()
                    .and_then(|value| value.get("method").and_then(Value::as_str))
                {
                    Some("Browser.getVersion") => json!({
                        "protocolVersion": "1.3",
                        "product": "Fixture/1.0",
                        "revision": "@fixture",
                        "userAgent": "fixture"
                    }),
                    _ => json!({}),
                };
                let reply = json!({ "id": id, "result": result });
                socket
                    .send(Message::text(reply.to_string()))
                    .map_err(|e| format!("the reply: {e}"))?;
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
