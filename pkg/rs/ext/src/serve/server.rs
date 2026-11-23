//! The server the serve child runs: a static root on both loopbacks,
//! answering the origin's `*.localhost` host on either. Requests are
//! bounded and paths stay under the root once resolved.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// How much of one request head is read.
const HEAD_MAX: usize = 16 * 1024;
/// How long one connection may take to send its head.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// How many connections may be open at once; past the cap the serve
/// answers 503 rather than growing without bound.
const CONNECTION_CAP: usize = 64;

/// Serve `dir` on `port` until the process is stopped; `csp` rides
/// every response as its `Content-Security-Policy` header, or none.
/// The loop ends with the process, so a returned code names a bind
/// that failed.
pub fn run(dir: &Path, port: u16, csp: Option<&str>) -> i32 {
    let root = match dir.canonicalize() {
        Ok(root) => root,
        Err(error) => {
            eprintln!("serve: {}: {error}", dir.display());
            return 1;
        }
    };
    let v4 = (Ipv4Addr::LOCALHOST, port);
    let v6 = (Ipv6Addr::LOCALHOST, port);
    let (first, second) = match (TcpListener::bind(v4), TcpListener::bind(v6)) {
        (Ok(first), Ok(second)) => (first, Some(second)),
        // A host without an IPv6 loopback is served on IPv4 alone.
        (Ok(first), Err(error)) if super::loopback_absent(&error) => (first, None),
        (first, second) => {
            let which = |listener: &Result<TcpListener, std::io::Error>, host: &str| {
                listener
                    .as_ref()
                    .err()
                    .map_or(String::new(), |error| format!(" {host}: {error}"))
            };
            eprintln!(
                "serve: port {port} did not bind:{}{}",
                which(&first, "127.0.0.1"),
                which(&second, "[::1]")
            );
            return 1;
        }
    };
    let live = &CONNECTIONS;
    let v6_thread = second.map(|second| {
        let root = root.clone();
        let csp = csp.map(str::to_owned);
        std::thread::spawn(move || listen(second, root, csp, live))
    });
    let csp = csp.map(str::to_owned);
    listen(first, root, csp, live);
    if let Some(thread) = v6_thread {
        let _ = thread.join();
    }
    0
}

/// Accept until the process ends, one bounded thread per connection
/// under the cap.
fn listen(listener: TcpListener, root: PathBuf, csp: Option<String>, live: &'static AtomicUsize) {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        if live.load(Ordering::Relaxed) >= CONNECTION_CAP {
            let _ = stream
                .write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        }
        let root = root.clone();
        let csp = csp.clone();
        std::thread::spawn(move || {
            CONNECTIONS.fetch_add(1, Ordering::Relaxed);
            answer(&mut stream, &root, csp.as_deref());
            CONNECTIONS.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// How much of one request body is read.
const BODY_MAX: usize = 64 * 1024;
/// The reserved path that answers the request itself as json: what the
/// origin received, for documents that must prove what reached it.
const ECHO_PATH: &str = "/_webprobe/echo";

/// Answer one connection: read a bounded head, resolve the target
/// under the root, and write one response.
fn answer(stream: &mut std::net::TcpStream, root: &Path, csp: Option<&str>) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    // One byte at a time stops at the head's end; the head is capped,
    // so this cannot grow past the bound.
    while head.len() < HEAD_MAX {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let head = String::from_utf8_lossy(&head);
    let mut words = head.split_whitespace();
    let (method, target) = match (words.next(), words.next()) {
        (Some(method), Some(target)) => (method.to_owned(), target.to_owned()),
        _ => return write_simple(stream, 400, "Bad Request", None, csp),
    };
    if target.split('?').next().unwrap_or("") == ECHO_PATH {
        return echo(stream, &method, &head, csp);
    }
    if method != "GET" && method != "HEAD" {
        return write_simple(stream, 405, "Method Not Allowed", None, csp);
    }
    let target = target.split('?').next().unwrap_or("");
    let path = match resolve(root, target) {
        Ok(path) => path,
        Err(()) => return write_simple(stream, 404, "Not Found", None, csp),
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return write_simple(stream, 404, "Not Found", None, csp);
    };
    let head_only = method == "HEAD";
    // A connection that ends mid-write is the client's to end.
    let _ = write_body(stream, &path, &bytes, head_only, csp);
}

/// The file `target` names under `root`, index.html for a directory;
/// `Err` for anything that escapes, does not decode, or is absent.
fn resolve(root: &Path, target: &str) -> Result<PathBuf, ()> {
    let decoded = percent_decode(target)?;
    if !decoded.starts_with('/') {
        return Err(());
    }
    let mut path = root.to_path_buf();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(()),
            other => path.push(other),
        }
    }
    let real = path.canonicalize().map_err(|_| ())?;
    if !real.starts_with(root) {
        return Err(());
    }
    if real.is_dir() {
        let index = real.join("index.html");
        return if index.is_file() { Ok(index) } else { Err(()) };
    }
    if real.is_file() { Ok(real) } else { Err(()) }
}

/// Decode `%XX` escapes; a malformed escape refuses the whole target.
fn percent_decode(target: &str) -> Result<String, ()> {
    let digit = |byte: u8| -> Result<u8, ()> {
        let hex = char::from(byte).to_digit(16).ok_or(())?;
        Ok(hex as u8)
    };
    let bytes = target.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let high = bytes.get(at + 1).copied().map(digit).ok_or(())??;
                let low = bytes.get(at + 2).copied().map(digit).ok_or(())??;
                out.push(high << 4 | low);
                at += 3;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// Answer the echo path: the request line, every header, and a bounded
/// body, as one json document — what the origin received.
fn echo(stream: &mut std::net::TcpStream, method: &str, head: &str, csp: Option<&str>) {
    let mut headers = std::collections::BTreeMap::new();
    let mut path = String::new();
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            continue;
        }
        if name == "host" {
            path = format!("http://{value}{}", ECHO_PATH);
            continue;
        }
        headers
            .entry(name)
            .or_insert_with(String::new)
            .push_str(value);
    }
    let mut body = Vec::new();
    if let Some(len) = head.lines().skip(1).find_map(|line| {
        line.split_once(':')
            .filter(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
    }) {
        let mut byte = [0u8; 1];
        let mut read = 0;
        while read < len.min(BODY_MAX) {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    body.push(byte[0]);
                    read += 1;
                }
                Err(_) => break,
            }
        }
    }
    let json = format!(
        "{{\"method\":{},\"path\":{},\"headers\":{{{}}},\"body\":{}}}",
        quote_json(method),
        quote_json(&path),
        headers
            .iter()
            .map(|(name, value)| format!("{}:{}", quote_json(name), quote_json(value)))
            .collect::<Vec<_>>()
            .join(","),
        quote_json(&String::from_utf8_lossy(&body)),
    );
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        json.len()
    );
    let mut head = head;
    if let Some(csp) = csp {
        head.push_str(&format!("Content-Security-Policy: {csp}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(json.as_bytes());
    let _ = stream.flush();
}

/// One string as a json string literal, control characters escaped.
fn quote_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// One bodyless response.
fn write_simple(
    stream: &mut std::net::TcpStream,
    code: u16,
    text: &str,
    kind: Option<&str>,
    csp: Option<&str>,
) {
    let mut head = format!("HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\n");
    if let Some(kind) = kind {
        head.push_str(&format!("Content-Type: {kind}\r\n"));
    }
    if let Some(csp) = csp {
        head.push_str(&format!("Content-Security-Policy: {csp}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.flush();
}

/// One response with its body, unless the request was a HEAD.
fn write_body(
    stream: &mut std::net::TcpStream,
    path: &Path,
    bytes: &[u8],
    head_only: bool,
    csp: Option<&str>,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        content_type(path),
        bytes.len()
    );
    if let Some(csp) = csp {
        head.push_str(&format!("Content-Security-Policy: {csp}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    if !head_only {
        stream.write_all(bytes)?;
    }
    stream.flush()
}

/// The content type one extension names; unknown extensions are
/// bytes.
fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}
