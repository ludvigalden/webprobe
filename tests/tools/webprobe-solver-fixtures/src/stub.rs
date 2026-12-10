//! A stub of the vendor's API on loopback. Every case's client is
//! built on a stub with `Client::at`; none builds the production
//! client, so no case can reach the paid service.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde_json::{Value as Json, json};

/// What a case's stub answers a request with.
pub type Answer = Arc<dyn Fn(&str, &Json) -> Json + Send + Sync>;

/// The running stub: its base URL and what it has been asked.
pub struct Stub {
    base: String,
    requests: Arc<Mutex<Vec<(String, Json)>>>,
}

impl Stub {
    /// Start a stub on loopback. `answer` sees each request's path and
    /// parsed body, and answers the JSON the stub writes back.
    pub fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let base = format!(
            "http://{}",
            listener.local_addr().expect("the bound address")
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some((path, body)) = read(&mut stream) else {
                    continue;
                };
                seen.lock()
                    .expect("the stub's log")
                    .push((path.clone(), body.clone()));
                let text = answer(&path, &body).to_string();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    text.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(text.as_bytes());
                let _ = stream.flush();
            }
        });
        Self { base, requests }
    }

    /// The base URL a case's client is built on.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Every request the stub has taken, oldest first: its path and body.
    pub fn requests(&self) -> Vec<(String, Json)> {
        self.requests.lock().expect("the stub's log").clone()
    }
}

/// One request off the socket: the request line's path and the parsed
/// body. `None` for a request that is not a whole POST with a body.
fn read(stream: &mut std::net::TcpStream) -> Option<(String, Json)> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = windows(&bytes, b"\r\n\r\n") {
            break at + 4;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while bytes.len() < head_end + length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    let path = head.split_whitespace().nth(1)?.to_owned();
    let body = serde_json::from_slice(&bytes[head_end..head_end + length]).unwrap_or(Json::Null);
    Some((path, body))
}

/// The first index of `needle` in `hay`, if it is there.
fn windows(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|window| window == needle)
}

/// The stub's answer to a `createTask` that is accepted.
pub fn created(task_id: &str) -> Json {
    json!({ "errorId": 0, "taskId": task_id })
}

/// The stub's answer to a `getTaskResult` that is ready, holding
/// `solution`.
pub fn ready(solution: Json) -> Json {
    json!({ "errorId": 0, "status": "ready", "solution": solution })
}

/// The stub's refusal of a `createTask`.
pub fn refused(code: &str, description: &str) -> Json {
    json!({ "errorId": 1, "errorCode": code, "errorDescription": description })
}

/// A Cloudflare challenge solution as the vendor documents it.
pub fn clearance() -> Json {
    json!({
        "token": "clearance-token",
        "cookies": { "cf_clearance": "clearance-token" },
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Stub"
    })
}

/// A widget solution as the vendor documents it.
pub fn token(value: &str) -> Json {
    json!({ "token": value, "gRecaptchaResponse": value })
}
