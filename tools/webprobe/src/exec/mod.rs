//! The interpreter: one walk of the program over the
//! [`BrowserDriver`] trait, one record per step, with the control-flow
//! vocabulary, `${…}` interpolation at run time and secrets pushed
//! through the redaction funnel as they bind.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ureq::unversioned::transport::{
    ChainedConnector, ConnectionDetails, Connector, RustlsConnector, TcpConnector, Transport,
};
use webprobe_driver::{BrowserDriver, PageError, Shot};
use webprobe_driver::{HostRule, TlsFront};
use webprobe_kdl::Value as KdlValue;
use webprobe_kdl::types::{
    ElementState, ExternalMode, GuardMode, LoadState, Op, Show as SchemaShow,
};
use webprobe_plan::policy::EVAL_TIMEOUT_MAX_MS;
use webprobe_plan::{
    Axis, Cond, ElementKind, Guards, History, Program, Site, Step, TargetVerb, cells,
    next_interpolation as next_reference,
};
use webprobe_report::{
    Artifact, ArtifactKind, Capture, Check, Code, Detail, Elision, Event, Exit, Expected, LeakScan,
    Limitation, NotRunCause, RunMeta, Show, Status, Step as Record, VerdictRecord,
};
use webprobe_report::{Cell, SECRET_FLOOR, SecretSource, SecretVault, SkipReason};

use crate::interrupt::Shared;
use crate::{Failure, Vetted};

mod append;
mod capture;
pub(crate) use capture::read_back;
pub(crate) mod external;
pub(crate) mod jar;

/// One webprobe-side request. No browser semantics ride it: only the
/// headers the document wrote, the jar's `Cookie`, and the body.
struct HttpAnswer {
    status: u64,
    url: String,
    /// The body as text; `None` for a body that is not UTF-8, which
    /// binds its bytes' facts but no `body`.
    body: Option<String>,
    /// The body's length in bytes.
    bytes: u64,
    /// The first [`HEAD_HEX_BYTES`] bytes of the body, as lower-case hex.
    head_hex: String,
    headers: Vec<(String, String)>,
    set_cookies: Vec<String>,
}

/// The most of a body an `http` step takes, as much as a `fetch`.
const HTTP_BODY_MAX_BYTES: u64 = 128 << 20;

/// Why an `http` request has no answer. Only an answer outside 2xx is
/// the verb's own miss an `optional` may absorb; every other cause is
/// a transport or request defect and always errors.
enum HttpFailure {
    /// The answer's status and the failure's text.
    Status(String, u16),
    /// A transport failure (`true`) or a request that could not be
    /// built (`false`).
    Other(String, bool),
}

/// Whether an HTTP status is a failure a later request may not repeat:
/// timeouts, throttling and server errors are transient; the rest of
/// the 4xx answers are the request's own.
fn status_retryable(status: u64) -> bool {
    matches!(status, 408 | 429) || status >= 500
}

/// What a step error's own cause says about a re-run, over its code's
/// flag: `navigation-failed` is retryable for a transport failure and a
/// transient HTTP status, final for the rest; `source-unavailable` is
/// retryable when the browser's transport failed, final when no
/// response was observed or the body could not be read.
fn cause_retry(code: Code, message: &str) -> Option<bool> {
    match code {
        Code::NavigationFailed => {
            if let Some(at) = message.find("HTTP ") {
                let digits: String = message[at + 5..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                return digits.parse::<u64>().ok().map(status_retryable);
            }
            // A request blocked in the browser was the document's own
            // `route … abort`, which blocks it again next time.
            Some(
                !(message.contains("no observable status")
                    || message.contains("history has no entry")
                    || message.contains("ERR_BLOCKED_BY_CLIENT")
                    // What the address itself answers, every time.
                    || message.contains("ERR_ABORTED")
                    || message.contains("ERR_TOO_MANY_REDIRECTS")
                    || message.contains("TooManyRedirects")
                    || message.contains("ERR_UNSAFE_PORT")
                    // Light loses the page to such an answer every time.
                    || message.contains("the light browser left the page")
                    // A form's answer is not asked for again unasked.
                    || message.contains("ERR_CACHE_MISS")
                    || message.contains("ERR_UNKNOWN_URL_SCHEME")),
            )
        }
        Code::DownloadFailed => match message.split_once("HTTP ") {
            Some((_, status)) => status
                .get(..3)
                .and_then(|status| status.parse().ok())
                .map(status_retryable),
            // As a `fetch` whose body breaks off.
            None => message.contains("broke off").then_some(true),
        },
        // Only a failed body request is transient; every other cause
        // keeps the code's final default, so a new message cannot turn
        // retryable by omission.
        Code::SourceUnavailable => message
            .contains(webprobe_driver::SOURCE_CALL_FAILED)
            .then_some(true),
        _ => None,
    }
}

/// What an action says whose page the server has not answered with.
const OPENED_LATE: &str = "; the page it opens has not come within the step's time";

/// How one webprobe-side request is bounded, and how far its transport
/// follows redirects by itself.
#[derive(Clone, Copy)]
struct Bound<'a> {
    /// The step's own bound: one budget for the whole exchange, from
    /// the lookup to the last byte of the body, so a silent origin ends
    /// the step at the bound instead of holding it.
    step: Duration,
    /// What is left of the one-shot run's whole budget (`timeout
    /// run-ms`); `None` names a run without one or a session's command.
    run: Option<Duration>,
    /// Redirects the transport follows itself: none for a `fetch`, which
    /// walks its own hops so that it decides per hop what may leave.
    redirects: u32,
    /// What ends the exchange before its bound: a cancel, a deadline.
    cancel: &'a webprobe_driver::Cancel,
}

impl Bound<'_> {
    /// The shorter of the step's own bound and what is left of the run's.
    fn left(&self) -> Duration {
        match self.run {
            Some(run) => self.step.min(run),
            None => self.step,
        }
    }
}

/// One webprobe-side request up to its answer. No browser semantics
/// ride it: only the headers the document wrote, the jar's `Cookie`,
/// and the body. `http_status_as_error` follows `any_status`: off, an
/// answer outside 2xx is a `Status` failure; on, it is an answer.
fn open_http(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    bound: Bound<'_>,
    any_status: bool,
    routes: Routes<'_>,
) -> Result<HttpHead, HttpFailure> {
    let Routes { host_map, front } = routes;
    let left = bound.left();
    let config = |direct: bool, roots: Option<ureq::tls::RootCerts>| {
        let builder = ureq::Agent::config_builder()
            .max_redirects(bound.redirects)
            // The `capture` posture turns the 4xx/5xx error off, so the
            // answer is a captured record whatever its status.
            .http_status_as_error(!any_status)
            // One bound covers the whole exchange: the connection, the
            // wait for the answer's head and the body alike.
            .timeout_per_call(Some(left))
            .timeout_connect(Some(left))
            .timeout_recv_response(Some(left))
            .timeout_recv_body(Some(left));
        // A mapped hostname's connection never takes the
        // environment's proxy, which would resolve the name itself.
        let builder = if direct { builder.proxy(None) } else { builder };
        match roots {
            Some(roots) => builder
                .tls_config(ureq::tls::TlsConfig::builder().root_certs(roots).build())
                .build(),
            None => builder.build(),
        }
    };
    // A run that maps hostnames resolves them here as its browser
    // does, every redirect hop included, so a mapped name never
    // reaches the host the system resolver or a proxy would name; a
    // TLS host is reached through the run's front and trusted on the
    // run's CA alone.
    // `localhost` and every `*.localhost` name are loopback by
    // construction, as the browser pins them, so a served site is
    // reached here even where the system resolver does not answer
    // for them, and never through a proxy.
    let agent = {
        let fronted = front.map(|front| {
            let ca = ureq::tls::Certificate::from_der(front.ca_der()).to_owned();
            (
                front.hosts().to_vec(),
                config(true, Some(ureq::tls::RootCerts::new_with_certs(&[ca]))),
            )
        });
        ureq::Agent::with_parts(
            config(false, None),
            MappedConnector {
                rules: host_map.to_vec(),
                direct: config(true, None),
                fronted,
                mapped: ().chain(TcpConnector::default()).chain(RustlsConnector::default()),
                system: ureq::unversioned::transport::DefaultConnector::default(),
            },
            MappedResolver {
                rules: host_map.to_vec(),
                system: ureq::unversioned::resolver::DefaultResolver::default(),
            },
        )
    };
    let uri: ureq::http::Uri = url
        .parse()
        .map_err(|error| HttpFailure::Other(format!("{method} {url}: the uri: {error}"), false))?;
    let mut request = ureq::http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let request = request
        .body(body.map(<[u8]>::to_vec).unwrap_or_default())
        .map_err(|error| {
            HttpFailure::Other(format!("{method} {url}: the request: {error}"), false)
        })?;
    crate::meters::http_sent(
        (method.len()
            + url.len()
            + headers
                .iter()
                .map(|(name, value)| name.len() + value.len() + 4)
                .sum::<usize>()
            + body.map_or(0, <[u8]>::len)) as u64,
    );
    let answered = apart("webprobe-http", bound.cancel, move |send| {
        let _ = send.send(agent.run(request));
    })
    .recv();
    let Some(answered) = answered else {
        return Err(HttpFailure::Other(
            format!("{method} {url}: the request was ended"),
            true,
        ));
    };
    let response = answered.map_err(|error| {
        // A bound that passed is named as one: the caller reads that the
        // origin did not answer within it, not that the answer failed.
        if let ureq::Error::Timeout(reason) = &error {
            return HttpFailure::Other(
                format!(
                    "{method} {url}: the origin did not answer within the bound: timeout: {reason}"
                ),
                true,
            );
        }
        let why = format!("{method} {url}: {error}");
        match error {
            ureq::Error::StatusCode(status) => HttpFailure::Status(why, status),
            _ => HttpFailure::Other(why, true),
        }
    })?;
    Ok(HttpHead::of(response))
}

/// What a thread of its own sends, taken as long as nothing ends the
/// step: the transport blocks where no cancel reaches, so it is left to
/// its own bound instead.
struct Apart<T> {
    recv: std::sync::mpsc::Receiver<T>,
    cancel: webprobe_driver::Cancel,
}

/// Run `work` on a thread of its own, at most one item ahead of its
/// reader. A thread that cannot be made sends nothing.
fn apart<T: Send + 'static>(
    name: &str,
    cancel: &webprobe_driver::Cancel,
    work: impl FnOnce(std::sync::mpsc::SyncSender<T>) + Send + 'static,
) -> Apart<T> {
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    let _ = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || work(send));
    Apart {
        recv,
        cancel: cancel.clone(),
    }
}

impl<T> Apart<T> {
    /// The next item; `None` once the step is to end, or the thread did.
    fn recv(&self) -> Option<T> {
        loop {
            if self.cancel.tripped() {
                return None;
            }
            match self.recv.recv_timeout(Duration::from_millis(50)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                other => return other.ok(),
            }
        }
    }
}

/// A body read on a thread of its own, chunk by chunk.
struct BodyReader {
    chunks: Apart<std::io::Result<Vec<u8>>>,
    chunk: std::io::Cursor<Vec<u8>>,
}

fn body_reader(body: ureq::Body, cancel: &webprobe_driver::Cancel) -> BodyReader {
    let chunks = apart("webprobe-body", cancel, move |send| {
        use std::io::Read as _;
        let mut reader = body.into_with_config().reader();
        loop {
            let mut chunk = vec![0u8; FETCH_CHUNK_BYTES];
            let read = match reader.read(&mut chunk) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                read => read,
            };
            let last = !matches!(read, Ok(1..));
            let sent = send.send(read.map(|read| {
                chunk.truncate(read);
                chunk
            }));
            if last || sent.is_err() {
                return;
            }
        }
    });
    BodyReader {
        chunks,
        chunk: std::io::Cursor::default(),
    }
}

impl std::io::Read for BodyReader {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if self.chunk.position() >= self.chunk.get_ref().len() as u64 {
            self.chunk = std::io::Cursor::new(
                self.chunks
                    .recv()
                    .unwrap_or_else(|| Err(std::io::Error::other("the read was ended")))?,
            );
        }
        self.chunk.read(into)
    }
}

/// One webprobe-side request read whole: the answer's head and its body.
/// A body that is not UTF-8 is kept as bytes, with no text: a binary
/// resource answers without failing the step, and its text is never
/// guessed.
fn send_http(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    bound: Bound<'_>,
    any_status: bool,
    routes: Routes<'_>,
) -> Result<HttpAnswer, HttpFailure> {
    let head = followed(method, url, headers, body, bound, any_status, routes)?;
    let url = head.url.clone();
    let mut raw = Vec::new();
    {
        use std::io::Read as _;
        let mut reader = body_reader(head.body, bound.cancel);
        let mut reader = (&mut reader).take(HTTP_BODY_MAX_BYTES + 1);
        reader.read_to_end(&mut raw).map_err(|error| {
            HttpFailure::Other(format!("{method} {url}: the body: {error}"), true)
        })?;
        if raw.len() as u64 > HTTP_BODY_MAX_BYTES {
            let most = HTTP_BODY_MAX_BYTES >> 20;
            return Err(HttpFailure::Other(
                format!("{method} {url}: the body is over {most} MiB"),
                false,
            ));
        }
    }
    crate::meters::http_received((head.head_bytes + raw.len()) as u64);
    let head_hex = hex_head(&raw);
    let bytes = raw.len() as u64;
    Ok(HttpAnswer {
        status: head.status,
        url,
        body: String::from_utf8(raw).ok(),
        bytes,
        head_hex,
        headers: head.headers,
        set_cookies: head.set_cookies,
    })
}

/// One exchange and the redirects it is sent on by, at most
/// `bound.redirects` of them, judged hop by hop as a `fetch`'s are:
/// `Authorization` and `Cookie` follow within the site, any other declared
/// header to the same origin alone. A 303, and a 301 or 302 to a `POST`,
/// ask again with `GET` and no body.
fn followed(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    bound: Bound<'_>,
    any_status: bool,
    routes: Routes<'_>,
) -> Result<HttpHead, HttpFailure> {
    let until = Instant::now() + bound.left();
    let most = bound.redirects;
    let (mut current, mut method, mut body) = (url.to_owned(), method, body);
    let mut sent = headers.to_vec();
    for hops in 0.. {
        let head = open_http(
            method,
            &current,
            &sent,
            body,
            Bound {
                step: until.saturating_duration_since(Instant::now()),
                run: None,
                redirects: 0,
                cancel: bound.cancel,
            },
            any_status,
            routes,
        )?;
        let location = head
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value.clone());
        let status = head.status;
        let Some(location) =
            location.filter(|_| most > 0 && matches!(status, 301 | 302 | 303 | 307 | 308))
        else {
            return Ok(head);
        };
        if hops == most {
            let why = format!("{method} {url}: redirected more than {most} times");
            return Err(HttpFailure::Other(why, false));
        }
        current = resolve_location(&current, &location).map_err(|why| {
            let why = format!("{method} {current}: the redirect's Location {location:?} {why}");
            HttpFailure::Other(why, false)
        })?;
        if (status == 303 && method != "HEAD") || (matches!(status, 301 | 302) && method == "POST")
        {
            method = "GET";
            body = None;
            sent.retain(|(name, _)| !name.to_ascii_lowercase().starts_with("content-"));
        }
        let (same_origin, same_site) = hop_relation(url, &current);
        sent.retain(|(name, _)| {
            let signs_in = ["authorization", "cookie"]
                .iter()
                .any(|held| name.eq_ignore_ascii_case(held));
            if signs_in { same_site } else { same_origin }
        });
    }
    unreachable!("the loop returns by the last hop")
}

/// An answer whose head is read and whose body is not: what an `http`
/// step reads to text and a `fetch` step streams to a file.
struct HttpHead {
    status: u64,
    url: String,
    headers: Vec<(String, String)>,
    set_cookies: Vec<String>,
    /// The status line and headers, in bytes, for the run's meters.
    head_bytes: usize,
    body: ureq::Body,
}

impl HttpHead {
    /// The body's length as the answer declares it, when it does. A
    /// message that is chunked and declares one too is judged by both.
    fn content_length(&self) -> Option<u64> {
        self.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse().ok())
    }

    /// How the answer's body ends, as its head says the transport reads
    /// it: chunking ends a chunked body whatever else the head says.
    fn framing(&self) -> Framing {
        let chunked = self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value
                    .to_ascii_lowercase()
                    .split(',')
                    .any(|token| token.trim() == "chunked")
        });
        if chunked {
            return Framing::Chunked;
        }
        match self.content_length() {
            Some(declared) => Framing::Length(declared),
            None => Framing::CloseDelimited,
        }
    }

    fn of(response: ureq::http::Response<ureq::Body>) -> Self {
        let set_cookies: Vec<String> = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        // Header names are answered lower-case (HTTP/2's own spelling);
        // a repeated header folds with `, ` as HTTP folding does.
        let mut headers: Vec<(String, String)> = Vec::new();
        for name in response.headers().keys() {
            let folded = response
                .headers()
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .collect::<Vec<_>>()
                .join(", ");
            headers.push((name.as_str().to_owned(), folded));
        }
        let status = u64::from(response.status().as_u16());
        let head_bytes = response.status().as_str().len()
            + headers
                .iter()
                .map(|(name, value)| name.len() + value.len() + 4)
                .sum::<usize>();
        let url = {
            use ureq::ResponseExt as _;
            response.get_uri().to_string()
        };
        Self {
            status,
            url,
            headers,
            set_cookies,
            head_bytes,
            body: response.into_body(),
        }
    }
}

/// Where a pinned hostname's connection goes: the socket, and the
/// mapped rule's hostname when a `--map-host` rule pinned it.
struct Pinned<'a> {
    socket: std::net::SocketAddr,
    rule: Option<&'a str>,
}

/// The pin of `uri`'s hostname, if it has one: a `--map-host` rule's
/// loopback target, or 127.0.0.1 for `localhost` and every
/// `*.localhost` name (RFC 6761), as the browser pins them. Neither
/// asks the system resolver or a proxy. `None` for every other name.
fn pinned<'a>(
    rules: &'a [HostRule],
    uri: &ureq::http::Uri,
) -> Result<Option<Pinned<'a>>, ureq::Error> {
    let Some(host) = uri.host() else {
        return Ok(None);
    };
    let rule = webprobe_driver::hostmap::lookup(rules, host);
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    let loopback = name == "localhost" || name.ends_with(".localhost");
    if rule.is_none() && !loopback {
        return Ok(None);
    }
    let port = match uri.port_u16() {
        Some(port) => port,
        None => match uri.scheme_str() {
            Some("https") => 443,
            Some("http") => 80,
            _ => return Err(ureq::Error::HostNotFound),
        },
    };
    Ok(Some(match rule {
        Some(rule) => Pinned {
            socket: rule.socket(port),
            rule: Some(rule.host()),
        },
        None => Pinned {
            socket: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            rule: None,
        },
    }))
}

/// The `http` step's resolver: a pinned hostname (a `--map-host`
/// rule's, or a `*.localhost` name) resolves to its loopback target
/// alone, never through the system; every other name resolves as it
/// always does.
#[derive(Debug)]
struct MappedResolver {
    rules: Vec<HostRule>,
    system: ureq::unversioned::resolver::DefaultResolver,
}

impl ureq::unversioned::resolver::Resolver for MappedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let Some(route) = pinned(&self.rules, uri)? else {
            return self.system.resolve(uri, config, timeout);
        };
        let mut addrs = self.empty();
        addrs.push(route.socket);
        Ok(addrs)
    }
}

/// Where an `http` step's hostnames go: the `--map-host` rules as the
/// browser resolves them, and the run's TLS front, when it has one.
#[derive(Clone, Copy)]
struct Routes<'a> {
    host_map: &'a [HostRule],
    front: Option<&'a TlsFront>,
}

/// The `http` step's connections: a pinned hostname's connection (a
/// `--map-host` rule's, or a `*.localhost` name's) is made here, to its
/// loopback target,
/// never through the environment's proxy; a TLS front's hostname is
/// verified against the run's CA alone, with the ordinary path and
/// name checks. Every other hostname connects as it always does.
#[derive(Debug)]
struct MappedConnector {
    rules: Vec<HostRule>,
    direct: ureq::config::Config,
    fronted: Option<(Vec<String>, ureq::config::Config)>,
    mapped: ChainedConnector<(), ChainedConnector<(), (), TcpConnector>, RustlsConnector>,
    system: ureq::unversioned::transport::DefaultConnector,
}

impl Connector<()> for MappedConnector {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(route) = pinned(&self.rules, details.uri)? else {
            return self.system.connect(details, chained);
        };
        let config = match (&self.fronted, route.rule) {
            (Some((hosts, config)), Some(rule)) if hosts.iter().any(|host| host == rule) => config,
            _ => &self.direct,
        };
        let mut addrs = details.resolver.empty();
        addrs.push(route.socket);
        let direct = ConnectionDetails {
            uri: details.uri,
            addrs,
            config,
            // Each connection builds its TLS configuration from the
            // config it names, never a cached one of another.
            request_level: true,
            resolver: details.resolver,
            now: details.now,
            timeout: details.timeout,
            current_time: details.current_time.clone(),
            run_connector: details.run_connector.clone(),
            register_shutdown: details.register_shutdown.clone(),
        };
        Ok(self.mapped.connect(&direct, chained)?.map(Transport::boxed))
    }
}

/// One `Set-Cookie` line as a jar write bound to the url it answered.
fn set_cookie_of(url: &str, raw: &str) -> webprobe_driver::CookieWrite {
    let mut write = webprobe_driver::CookieWrite {
        url: Some(url.to_owned()),
        ..Default::default()
    };
    for part in raw.split(';') {
        let part = part.trim();
        if write.name.is_empty() {
            if let Some((name, value)) = part.split_once('=') {
                write.name = name.trim().to_owned();
                write.value = value.trim().to_owned();
            }
            continue;
        }
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        match name.trim().to_ascii_lowercase().as_str() {
            "domain" => write.domain = Some(value.trim().to_owned()),
            "path" => write.path = Some(value.trim().to_owned()),
            "secure" => write.secure = Some(true),
            "httponly" => write.http_only = Some(true),
            "samesite" => write.same_site = Some(value.trim().to_owned()),
            _ => {}
        }
    }
    write
}

/// A popup no block wrapped is closed and recorded. What it asked for
/// while it stood is not heard, so `external=block`, which holds that
/// nothing left, cannot pass it; else it is a warning.
pub(crate) fn popup_mode(external: ExternalMode) -> GuardMode {
    match external {
        ExternalMode::Block => GuardMode::Fail,
        _ => GuardMode::Warn,
    }
}

/// The words a popup's failure under `external=block` ends on.
pub(crate) fn popup_unheard(external: ExternalMode) -> &'static str {
    match external {
        ExternalMode::Block => {
            "; what it asked for is not heard, so external=block cannot hold: wrap it in a \
             `popup` block"
        }
        _ => "",
    }
}

/// The words on a request that went past a route end with.
pub(crate) const ROUTE_PAST: &str = ": keep it from its host with `allow-hosts`, or let it through \
     by a later `route \"<its address>\" continue`";

/// Whether a step reads the current page: what it holds, or its address,
/// which a page that did not load must not answer for either.
fn reads_the_page(step: &Step) -> bool {
    matches!(
        step,
        Step::PageRead { .. }
            | Step::WaitUrl { .. }
            | Step::ElementRead { .. }
            | Step::HtmlRead { .. }
            | Step::AttrRead { .. }
            | Step::Count { .. }
            | Step::ListRead { .. }
            | Step::StyleRead { .. }
            | Step::BoxRead { .. }
            | Step::OverflowRead { .. }
            | Step::HitTest { .. }
            | Step::Eval { .. }
            | Step::Wait { .. }
            | Step::WaitText { .. }
            | Step::ExpectFocused { .. }
    )
}

/// The step timeout when a step names none.
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// How long a `click` or `tap` waits for an element a person could not
/// yet use (covered, disabled, not shown) before it fails, within the
/// step's own bound.
const ACTIONABLE_WAIT: Duration = Duration::from_secs(5);

/// What a check over each item of a list saw where there is none: a page
/// that lost its list must not read as a pass.
const NO_ITEMS: &str = "an empty list, so nothing to judge";

/// The widest picture made, in pixels: past what a browser draws.
const WIDEST_SHOT: u64 = 1 << 16;

/// An element's place: left, top, width and height.
type PageBox = (f64, f64, f64, f64);

/// What a miss on a page that never went anywhere says of it.
const UNOPENED: &str = "the page has opened no address, so it is blank (a `page` without a name \
                        closes at its block's end)";

/// An `eval` answer is bounded: at most 64 KiB of JSON, at most 5 s.
const EVAL_RETURN_MAX_BYTES: usize = 64 * 1024;

/// The longest slice any interpreter-side stay sleeps before checking
/// the run's interruption again.
const SLEEP_SLICE: Duration = Duration::from_millis(50);

/// What `expect-all-matches` found: how many matches the pattern has in
/// the text, and the first that fails the comparison with its index.
struct Matches {
    total: usize,
    violating: Option<(String, usize)>,
}

/// Why a reference did not resolve, and whether the cause is an entry
/// the data lacks (a key or an index past the end) rather than a name
/// nothing bound or a path that does not fit the value.
struct Miss {
    why: String,
    absent: bool,
}

impl Miss {
    fn absent(why: String) -> Self {
        Miss { why, absent: true }
    }
}

impl From<String> for Miss {
    fn from(why: String) -> Self {
        Miss { why, absent: false }
    }
}

/// A captured value: one scalar, the rows of a list read, one row a
/// loop variable holds, or the bindings a fragment exports.
#[derive(Clone, Debug)]
enum Val {
    Scalar(Scalar),
    List(Vec<Row>),
    Row(Row),
    Namespace(BTreeMap<String, Val>),
}

impl Val {
    fn render(&self) -> String {
        match self {
            Val::Scalar(scalar) => scalar.render(),
            Val::Row(row) => row.render(),
            Val::List(rows) => rows.iter().map(Row::render).collect::<Vec<_>>().join(", "),
            Val::Namespace(fields) => fields
                .iter()
                .map(|(name, value)| format!("{name}={}", value.render()))
                .collect::<Vec<_>>()
                .join(" | "),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Scalar {
    Str(String),
    Bool(bool),
    Null,
}

impl Scalar {
    fn render(&self) -> String {
        match self {
            Scalar::Str(text) => text.clone(),
            Scalar::Bool(flag) => flag.to_string(),
            Scalar::Null => "null".to_owned(),
        }
    }

    fn numeric(&self) -> Option<f64> {
        match self {
            // `nan` and `infinity` are words of a page, not its numbers.
            Scalar::Str(text) => number_of(text),
            Scalar::Bool(flag) => Some(f64::from(*flag as u8)),
            Scalar::Null => None,
        }
    }
}

/// One accumulation `list … append-to=` builds across a loop: its bound
/// and what it has shed, the field order its first row set, and the
/// step it reports under.
#[derive(Clone, Debug)]
struct Appending {
    limit: u64,
    elide: bool,
    /// Rows dropped past the bound, under `append-overflow=elide`.
    elided: u64,
    /// The first appending read's field order: every row is written in
    /// it, so the accumulation is one shape whatever order a read
    /// listed its fields in.
    order: Option<Vec<String>>,
    secret: bool,
    save: Option<bool>,
    site: Site,
    /// How many frames enclosed the loop that opened it.
    depth: usize,
}

/// One row of a captured list: a scalar, or a record of named fields.
#[derive(Clone, Debug)]
enum Row {
    Item(Scalar),
    Record(Vec<(String, String)>),
}

impl Row {
    fn render(&self) -> String {
        match self {
            Row::Item(scalar) => scalar.render(),
            Row::Record(fields) => fields
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join(" | "),
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        match self {
            Row::Record(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.as_str()),
            Row::Item(_) => None,
        }
    }
}

/// The fields a record does have, as a clause.
fn but(has: &[&str]) -> String {
    if has.is_empty() {
        return String::new();
    }
    let more = if has.len() > 12 { ", …" } else { "" };
    let has = &has[..has.len().min(12)];
    format!("; it has `{}`{more}", has.join("`, `"))
}

/// Why a run's steps stopped running where they did.
#[derive(Clone, Copy, PartialEq)]
enum Abort {
    /// A step errored; its record carries the code.
    Error,
    /// A `retry-until` poll's read found its target absent: the poll
    /// ends without a record and the next one reads again.
    Miss,
}

/// What one step decided about its containing sequence.
enum Flow {
    Next,
    Abort(Abort),
}

/// The scope a screenshot resolved to: the shot, its clip origin (its
/// masks translate against it), and whether masks stay in viewport
/// coordinates. `Done` carries an already-recorded outcome, `Moved` says
/// that the page went to another document as it was measured.
enum ResolvedShot {
    Shot(Shot, Option<(f64, f64)>, bool),
    Done(Flow),
    Moved,
}

/// What an execution needs from its caller.
pub(crate) struct Execution<'a> {
    pub(crate) program: &'a Program,
    pub(crate) shared: &'a Shared,
    pub(crate) runid: &'a str,
    pub(crate) class: &'a str,
    pub(crate) class_source: &'a str,
    /// What the document declared it is for: an extraction run is
    /// judged by the required captures it executed as well as checks.
    pub(crate) purpose: webprobe_report::Purpose,
    pub(crate) queued_ms: u64,
    pub(crate) limits: Vec<Limitation>,
    /// The origins the header's `serve` records bound, name to origin,
    /// seeded before the first step.
    pub(crate) origins: Vec<(String, String)>,
    /// The caller's `--set` bindings, name to value.
    pub(crate) sets: &'a [(String, String)],
    /// Whether `--bail` stops the matrix at the first non-passing cell.
    pub(crate) bail: bool,
    /// The document root host paths resolve under.
    pub(crate) root: PathBuf,
    /// The host reads vet resolved and read before the lease.
    pub(crate) hosts: &'a webprobe_vet::host::HostReads,
    /// The run tree's downloads directory, where download steps land.
    pub(crate) downloads: PathBuf,
    /// The run tree's shots directory, where screenshot steps land.
    pub(crate) shots: PathBuf,
    /// The run tree's audits directory, where each `axe` step's
    /// violation records land.
    pub(crate) audits: PathBuf,
    /// The `har` header's opt-in capture: one HAR of the run's browser
    /// traffic at the end.
    pub(crate) har: bool,
    /// The run tree's net directory, where the `har` capture lands.
    pub(crate) net: PathBuf,
    /// The secret registry every emitter and the leak scan share.
    pub(crate) secrets: SecretVault,
    /// How a `provider` step is served. `None` when nothing declared a
    /// provider — vet refused every provider step before the lease, so
    /// dispatch holds only the fail-closed name.
    pub(crate) providers: Option<&'a mut dyn webprobe_provider::Host>,
    /// The manifest the run accepted, when it accepted one: where a
    /// `secret` step naming a command source finds its command. `None`
    /// when no manifest stands, so such a step refuses by name.
    pub(crate) sources: Option<&'a webprobe_provider::manifest::Manifest>,
    /// How an external-tool audit step starts its children, under the
    /// run's held grant. `None` where no grant backs the execution.
    pub(crate) external: Option<&'a dyn webprobe_provider::subprocess::Launcher>,
    /// The browser binary the run resolved and launched: the full-class
    /// install an external tool reuses as its own engine.
    pub(crate) browser: Option<PathBuf>,
    /// The `--map-host` rules the browser resolves under, a TLS
    /// front's hostnames already onto its listeners; an `http` step
    /// resolves the same hostnames the same way.
    pub(crate) host_map: &'a [HostRule],
    /// The run's TLS front, whose CA an `http` step trusts for the
    /// front's hostnames alone.
    pub(crate) front: Option<&'a TlsFront>,
    /// Where a saveable capture lands: the document's `capture-storage`,
    /// or a session's `init` one.
    pub(crate) capture_storage: webprobe_plan::CaptureStorage,
    /// What the browser solves challenges with; `None` when automation
    /// is declared, and for an engine, which declares no challenge
    /// handling.
    pub(crate) solver: Option<&'a webprobe_driver::SolverLaunch>,
}

/// The session-scope bindings a segment sees and leaves: every `set`
/// a segment ran and every `run` `set` value, held across commands with
/// their secrecy. The interpreter owns the value type; the session module
/// holds this opaquely.
#[derive(Clone, Default)]
pub(crate) struct SessionScope {
    bindings: BTreeMap<String, (Val, bool)>,
    /// The origins the external guard holds internal: the session's
    /// page persists past its segments, so the targets an earlier
    /// segment navigated to stay internal to the later ones.
    allowed: BTreeSet<String>,
    /// The last capture file number the session handed out, so a number
    /// whose file was deleted is never reused across commands.
    capture_seq: u64,
    /// The capture files the latest segment's read-back withheld.
    pub(crate) withheld: Vec<String>,
    /// The last numbers of the shots, audits and bodies, whose files the
    /// commands write into one directory each.
    file_seqs: (u64, u64, u64),
    /// Which shots hold several pixels to a CSS pixel, and how many.
    shot_scales: BTreeMap<PathBuf, f64>,
    /// Whether a document went to the blank page on purpose.
    blank_meant: bool,
    /// The events of a segment that ended without a verdict of its own.
    pub(crate) walked: Vec<Event>,
    /// The step such a segment ended in, by its name and line.
    pub(crate) stopped: Option<Stopped>,
}

/// The step a segment ended in: its node, its line, and the document the
/// line counts in.
#[derive(Clone)]
pub(crate) struct Stopped {
    pub(crate) node: String,
    pub(crate) line: u32,
    pub(crate) of: String,
}

impl SessionScope {
    /// Whether the external guard holds `url` internal.
    pub(crate) fn holds(&self, url: &str) -> bool {
        asked_of(url).is_none_or(|origin| self.allowed.contains(&origin))
    }

    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.bindings.keys().cloned().collect()
    }

    /// A session `reset`: the bindings and the origins the external
    /// guard held internal go, as a new fetch's would. The capture file
    /// numbers belong to the run tree, which the reset keeps, so the
    /// next capture still never reuses one.
    pub(crate) fn reset(&mut self) {
        self.bindings.clear();
        self.allowed.clear();
        self.withheld.clear();
        self.walked.clear();
        self.stopped = None;
    }

    /// Bind one string value; the caller has already refused a rebind.
    pub(crate) fn bind(&mut self, name: &str, value: &str, secret: bool) {
        self.bindings.insert(
            name.to_owned(),
            (Val::Scalar(Scalar::Str(value.to_owned())), secret),
        );
    }

    /// The binding's rendered value, for `vars` read-back.
    pub(crate) fn rendered(&self, name: &str) -> Option<String> {
        self.bindings.get(name).map(|(value, _)| value.render())
    }

    pub(crate) fn secret(&self, name: &str) -> bool {
        self.bindings.get(name).is_some_and(|(_, secret)| *secret)
    }
}

/// Execute `execution.program` over `driver` and decide the run. The
/// walk stays between the launch proof and the teardown, so the browser
/// is torn down by the caller on every way out.
pub(crate) fn execute(
    execution: &mut Execution<'_>,
    driver: &mut dyn BrowserDriver,
) -> Result<Vetted, Failure> {
    let Execution {
        program,
        shared,
        runid,
        class,
        class_source,
        purpose,
        queued_ms,
        limits,
        origins,
        sets,
        bail,
        root,
        hosts,
        downloads,
        shots,
        audits,
        secrets,
        providers,
        sources,
        external,
        browser,
        har,
        net,
        host_map,
        front,
        capture_storage,
        solver,
    } = execution;
    // A deadline or a lease fault ends the wait it falls in, not the
    // step after it.
    driver.arm_cancel(crate::interrupt::lock(shared).cancel.clone());
    driver.arm_redaction(redaction(secrets));
    let mut interp = Interp {
        shared,
        driver,
        base: program.base.clone(),
        class: (*class).to_owned(),
        guards: program.guards,
        step_timeout_ms: program.step_timeout_ms,
        block_until: None,
        report: webprobe_report::Run::new(),
        events: Vec::new(),
        scopes: vec![BTreeMap::new()],
        secret_names: BTreeSet::new(),
        pieces: BTreeSet::new(),
        answers: BTreeMap::new(),
        landed: None,
        unset_params: BTreeMap::new(),
        placed: false,
        stopped: None,
        blank_meant: false,
        appends: BTreeMap::new(),
        vault: secrets.clone(),
        groups: Vec::new(),
        cell: None,
        bail: *bail,
        root: root.clone(),
        hosts,
        downloads: downloads.clone(),
        shots: shots.clone(),
        shot_seq: 0,
        shot_scales: BTreeMap::new(),
        audits: audits.clone(),
        audit_seq: 0,
        body_seq: 0,
        har: *har,
        net: net.clone(),
        runid: runid.to_string(),
        class_source: (*class_source).to_owned(),
        queued_ms: *queued_ms,
        started: Instant::now(),
        executed: false,
        contexts: 0,
        persistent: program.process.persistent_profile.is_some(),
        ignore_https_errors: program.process.ignore_https_errors,
        session: None,
        persisted: BTreeSet::new(),
        providers: providers.take(),
        sources: *sources,
        external: *external,
        browser: browser.clone(),
        host_map,
        front: *front,
        axe_bundle: None,
        external_allow: BTreeSet::new(),
        poll: None,
        capture_storage: *capture_storage,
        solver: *solver,
        inline_total: 0,
        forced_abort: false,
        capture_next: 0,
        resolved: BTreeMap::new(),
    };
    // A persistent profile is the browser's own default context: its
    // jar is the reused profile's, shared by every context of the run.
    if interp.persistent {
        interp.driver.enable_shared_profile();
    }
    for limit in limits {
        interp.report.declare(*limit);
    }
    if matches!(interp.guards.external, ExternalMode::Record) {
        interp.declare_limit(Limitation::ExternalRequestsUnrecorded);
    }
    // CSP violations are unobservable on the light class: a guard
    // watching them there stands as a declared limit, never a claim.
    if interp.class == "light" && !matches!(interp.guards.csp_violation, GuardMode::Off) {
        interp.declare_limit(Limitation::CspUnobservableOnLight);
    }
    // The light engine announces no popup target: a page the walk did
    // not wrap can be neither closed nor reported there.
    if interp.class == "light" {
        interp.declare_limit(Limitation::PopupsUnobservableOnLight);
    }
    interp.report.set_purpose(*purpose);
    interp.seed(program, origins, sets);
    interp.arm_proxy_credentials(program)?;
    interp.arm_host_guard(program)?;
    if matches!(interp.guards.external, ExternalMode::Block) {
        interp.driver.hear_external();
    }
    if hears_requests(&program.body) {
        interp.driver.hear_requests();
    }
    interp.arm_solver(program)?;
    // The external guard's allowed origins, after the seed so a `base`
    // written as a whole reference (`base "${site}"`) resolves: every
    // serve origin and the base before the first step, each navigation
    // widening the set with its own target below.
    if matches!(interp.guards.external, ExternalMode::Block) {
        for (_, origin) in origins {
            interp.allow_origin(origin);
        }
        if let Some(base) = &program.base
            && let Ok(resolved) = interp.interp(base)
        {
            interp.allow_origin(&resolved);
        }
    }
    // The capture arms before the first step, so no page's load burst is
    // missed; the artifact itself lands at the verdict.
    if interp.har
        && let Err(error) = interp.driver.arm_har()
    {
        return Err(match step_error(&error) {
            Some((code, message)) => Failure::coded(code, message),
            None => backend_failure(error),
        });
    }
    if has_source_read(&program.body)
        && let Err(error) = interp.driver.arm_source()
    {
        return Err(match step_error(&error) {
            Some((code, message)) => Failure::coded(code, message),
            None => backend_failure(error),
        });
    }
    interp.driver.keep_files(interp.downloads.clone());
    let walked = interp.body(&program.body);
    let saved = interp.saved_files();
    let walked = walked.and_then(|flow| saved.map(|()| flow));
    if walked.is_err() {
        // The run ends without a verdict, but the files it wrote are
        // still read back: a secret never stays on disk behind a failure,
        // and a read-back that fails is the failure.
        interp.scan_capture_files()?;
    }
    walked?;
    interp.finish(None)
}

/// Execute one session segment over the session's live driver, seeded
/// with the session's bindings and leaving in `scope` every name the
/// segment bound at its top level. The session's default context and
/// default page persist past the segment; a client cancellation or the
/// session deadline aborts the walk at the next step boundary.
pub(crate) fn execute_segment(
    execution: &mut Execution<'_>,
    driver: &mut dyn BrowserDriver,
    scope: &mut SessionScope,
) -> Result<Vetted, Failure> {
    let Execution {
        program,
        shared,
        runid,
        class,
        class_source,
        purpose,
        queued_ms,
        limits,
        root,
        hosts,
        downloads,
        shots,
        audits,
        secrets,
        providers,
        sources,
        external,
        browser,
        har,
        net,
        host_map,
        front,
        capture_storage,
        solver,
        ..
    } = execution;
    let seeded: BTreeMap<String, Val> = scope
        .bindings
        .iter()
        .map(|(name, (value, _))| (name.clone(), value.clone()))
        .collect();
    // The secrecy the segment was seeded with rides along through the
    // scope's own marking, whatever bound it.
    let secret_names: BTreeSet<String> = scope
        .bindings
        .keys()
        .filter(|name| scope.secret(name))
        .cloned()
        .collect();
    // The session's cancellation cell rides with the walk: every abort
    // source has tripped or will trip it beside its boundary flag, and
    // the driver's wait loops observe it within one poll slice.
    let cancel = crate::interrupt::lock(shared).cancel.clone();
    driver.arm_cancel(cancel);
    driver.arm_redaction(redaction(secrets));
    // A session's commands each start from the default context: the
    // pointer the previous command left on a named context resets here,
    // so the next bare segment runs in the default context's page.
    driver.enter_default_context();
    // The default page itself persists too: each segment parks it at
    // its end and re-enters it at its start, the same target.
    driver.enable_sticky_default_page();
    let mut interp = Interp {
        shared,
        driver,
        base: program.base.clone(),
        class: (*class).to_owned(),
        guards: program.guards,
        step_timeout_ms: program.step_timeout_ms,
        block_until: None,
        report: webprobe_report::Run::new(),
        events: Vec::new(),
        scopes: vec![seeded],
        secret_names,
        pieces: BTreeSet::new(),
        answers: BTreeMap::new(),
        landed: None,
        unset_params: BTreeMap::new(),
        placed: false,
        stopped: None,
        blank_meant: false,
        appends: BTreeMap::new(),
        vault: secrets.clone(),
        groups: Vec::new(),
        cell: None,
        bail: false,
        root: root.clone(),
        hosts,
        downloads: downloads.clone(),
        shots: shots.clone(),
        shot_seq: 0,
        shot_scales: BTreeMap::new(),
        audits: audits.clone(),
        audit_seq: 0,
        body_seq: 0,
        har: *har,
        net: net.clone(),
        runid: runid.to_string(),
        class_source: (*class_source).to_owned(),
        queued_ms: *queued_ms,
        started: Instant::now(),
        executed: false,
        contexts: 0,
        persistent: false,
        ignore_https_errors: program.process.ignore_https_errors,
        session: Some(SessionMode {
            default_context: true,
        }),
        persisted: BTreeSet::new(),
        providers: providers.take(),
        sources: *sources,
        external: *external,
        browser: browser.clone(),
        host_map,
        front: *front,
        axe_bundle: None,
        external_allow: BTreeSet::new(),
        poll: None,
        capture_storage: *capture_storage,
        solver: *solver,
        inline_total: 0,
        forced_abort: false,
        capture_next: scope.capture_seq,
        resolved: BTreeMap::new(),
    };
    (interp.shot_seq, interp.audit_seq, interp.body_seq) = scope.file_seqs;
    interp.shot_scales.clone_from(&scope.shot_scales);
    interp.blank_meant = scope.blank_meant;
    interp.report.set_purpose(*purpose);
    // The session's browser keeps the solver its first command armed.
    interp.arm_solver(program)?;
    interp.arm_host_guard(program)?;
    if matches!(interp.guards.external, ExternalMode::Block) {
        interp.driver.hear_external();
    }
    // What a later command of the session holds is not known yet.
    interp.driver.hear_requests();
    for limit in limits {
        interp.report.declare(*limit);
    }
    if matches!(interp.guards.external, ExternalMode::Record) {
        interp.declare_limit(Limitation::ExternalRequestsUnrecorded);
    }
    if interp.class == "light" && !matches!(interp.guards.csp_violation, GuardMode::Off) {
        interp.declare_limit(Limitation::CspUnobservableOnLight);
    }
    // The light engine announces no popup target: a page the walk did
    // not wrap can be neither closed nor reported there.
    if interp.class == "light" {
        interp.declare_limit(Limitation::PopupsUnobservableOnLight);
    }
    // A segment's allowed origins start from those earlier segments
    // reached and its own base; every navigation inside the walk widens
    // the set with its own target.
    interp.external_allow.clone_from(&scope.allowed);
    if matches!(interp.guards.external, ExternalMode::Block)
        && let Some(base) = &program.base
        && let Ok(resolved) = interp.interp(base)
    {
        interp.allow_origin(&resolved);
    }
    // A session arms the document watch wherever the class declares it,
    // so a later segment's `source=#true` finds the navigation it follows.
    // A class that declares no `source-body` refuses the watch, which
    // is no failure; any other refusal ends the command by name.
    if let Err(error) = interp.driver.arm_source()
        && !matches!(error, PageError::CapabilityRefused(_))
    {
        return Err(match step_error(&error) {
            Some((code, message)) => Failure::coded(code, message),
            None => backend_failure(error),
        });
    }
    interp.driver.keep_files(interp.downloads.clone());
    let walked = interp.body(&program.body);
    let saved = interp.saved_files();
    let walked = walked.and_then(|flow| saved.map(|()| flow));
    interp.harvest(scope);
    scope.capture_seq = interp.capture_next;
    scope.file_seqs = (interp.shot_seq, interp.audit_seq, interp.body_seq);
    scope.shot_scales = std::mem::take(&mut interp.shot_scales);
    scope.blank_meant = interp.blank_meant;
    if walked.is_err() {
        // The withheld files are the session's to apply, whichever way
        // the command ended; a read-back that fails is the failure.
        scope.withheld = interp.scan_capture_files()?;
        scope.walked = std::mem::take(&mut interp.events);
        scope.stopped = interp.stopped.take();
    }
    walked?;
    let mut withheld = Vec::new();
    let vetted = interp.finish(Some(&mut withheld));
    scope.withheld = withheld;
    vetted
}

/// What a session segment runs under: the interpreter keeps the
/// session's default context open past the segment instead of closing
/// it with the page block that opened it.
struct SessionMode {
    default_context: bool,
}

/// The interpreter's own lifetime (`'a`: what it borrows for the whole
/// walk) and the shorter one the provider host borrows under (`'p`:
/// the caller's dispatch scope).
struct Interp<'a, 'p> {
    shared: &'a Shared,
    driver: &'a mut dyn BrowserDriver,
    base: Option<String>,
    class: String,
    guards: Guards,
    /// The header's `timeout step-ms`, the bound of a browser or `http`
    /// step that names none of its own.
    step_timeout_ms: Option<u64>,
    /// When the `timeout-ms` of an enclosing block runs out: no step
    /// inside waits past it.
    block_until: Option<Instant>,
    report: webprobe_report::Run,
    events: Vec<Event>,
    /// The scope stack: the probe's frame first, then one frame per
    /// context, loop, matrix cell and fragment.
    scopes: Vec<BTreeMap<String, Val>>,
    /// The names bound secret, whatever marked them so.
    secret_names: BTreeSet<String>,
    /// The names bound from a secret, a field or an item of it or a copy
    /// under another name; a fragment's export by its `export.name`. What
    /// a step shows of one is withheld. A piece is no form of its own:
    /// `admin` out of a secret record is an ordinary word elsewhere.
    pieces: BTreeSet<String>,
    /// The names bound to an HTTP answer: its `.status` is the server's
    /// number, no secret's bytes.
    answers: BTreeMap<String, String>,
    /// Where the last navigation step left its page.
    landed: Option<String>,
    /// The step a session's segment ended in without a verdict.
    stopped: Option<Stopped>,
    /// Whether a step went to the blank page on purpose.
    blank_meant: bool,
    /// The params the caller gave no value and the header no default,
    /// and whether each is secret.
    unset_params: BTreeMap<String, bool>,
    /// Whether the failure that ends the run names its step already.
    placed: bool,
    /// The accumulations `list … append-to=` builds, by name.
    appends: BTreeMap<String, Appending>,
    vault: SecretVault,
    /// The label segments every step path inside carries: group labels
    /// and loop iterations.
    groups: Vec<String>,
    /// The matrix cell the steps being recorded belong to.
    cell: Option<usize>,
    bail: bool,
    root: PathBuf,
    /// The host reads vet resolved and read before the lease.
    hosts: &'a webprobe_vet::host::HostReads,
    downloads: PathBuf,
    /// The run tree's shots directory, and the sequence number of the
    /// last shot written.
    shots: PathBuf,
    shot_seq: u64,
    /// How many pixels of each shot make a CSS pixel, where not one.
    shot_scales: BTreeMap<PathBuf, f64>,
    /// The run tree's audits directory, and the sequence number of the
    /// last `axe` record file written.
    audits: PathBuf,
    audit_seq: u64,
    /// The `har` header's opt-in capture, and the run tree's `net`
    /// directory its artifact lands in.
    har: bool,
    net: PathBuf,
    /// The sequence number of the last `http` body saved under `net`.
    body_seq: u64,
    runid: String,
    class_source: String,
    queued_ms: u64,
    started: Instant,
    executed: bool,
    /// How many context blocks the walk is inside; a page with none
    /// around it opens its own implicit context.
    contexts: usize,
    /// The run reuses a caller-supplied profile: its jar is disclosed
    /// in the verdict, names and domains only.
    persistent: bool,
    /// The `ignore-https-errors` flag every context wrote identically.
    ignore_https_errors: bool,
    /// The session modes, `None` for a one-shot walk.
    session: Option<SessionMode>,
    /// The names a `set` bound: the only ones a session carries on.
    persisted: BTreeSet<String>,
    /// How a `provider` step is served, when the caller wired one.
    providers: Option<&'p mut dyn webprobe_provider::Host>,
    /// The manifest the run accepted, where a `secret` step naming a
    /// command source finds its command.
    sources: Option<&'a webprobe_provider::manifest::Manifest>,
    /// How an external-tool audit step starts children, under the
    /// grant; `None` where no grant backs this walk.
    external: Option<&'a dyn webprobe_provider::subprocess::Launcher>,
    /// The browser binary the run launched, an external tool's engine.
    browser: Option<PathBuf>,
    /// The `--map-host` rules, which an `http` step resolves under.
    host_map: &'a [HostRule],
    /// The run's TLS front, for an `http` step to a front hostname.
    front: Option<&'a TlsFront>,
    /// The axe-core bundle the toolchain resolved this run, fetched
    /// once however many `axe` steps the document holds.
    axe_bundle: Option<String>,
    /// The origins the external guard holds internal: every serve
    /// origin, the base, and each URL the run itself navigates to. A
    /// request anywhere else is a leak.
    external_allow: BTreeSet<String>,
    /// Inside a `retry-until` poll: the absent-target miss of the
    /// current poll, if one ended it.
    poll: Option<Option<String>>,
    /// The document's (or session's) `capture-storage`.
    capture_storage: webprobe_plan::CaptureStorage,
    /// The browser's challenge solver, armed once before the first
    /// context; `None` when automation is declared.
    solver: Option<&'a webprobe_driver::SolverLaunch>,
    /// The bytes of the inline captures this walk has held so far.
    inline_total: u64,
    /// A capture breached its inline ceiling: the step recorded its
    /// error, and the sequence aborts after it.
    forced_abort: bool,
    /// The last capture file number handed out; it only grows.
    capture_next: u64,
    /// Each reference resolved in this walk, with the one value it
    /// bound: a second `secret` step naming it starts no source again.
    resolved: BTreeMap<String, (SecretSource, String)>,
}

impl Interp<'_, '_> {
    /// Bind the header's params and serve origins before the first
    /// step. A param the caller neither set nor gave a default stays
    /// unbound: using it is a run-time error, never an empty value.
    fn seed(&mut self, program: &Program, origins: &[(String, String)], sets: &[(String, String)]) {
        for (name, origin) in origins {
            self.bind(name, Val::Scalar(Scalar::Str(origin.clone())), None);
        }
        for param in &program.params {
            let Some(spelled) = sets
                .iter()
                .find(|(name, _)| name == &param.name)
                .map(|(_, value)| value.clone())
                .or_else(|| param.default.as_ref().map(literal))
            else {
                self.unset_params.insert(param.name.clone(), param.secret);
                continue;
            };
            let source = param.secret.then_some(SecretSource::Param);
            self.bind(&param.name, Val::Scalar(Scalar::Str(spelled)), source);
        }
    }

    /// Hand the browser the proxy's credential, once, before the first
    /// context: the value of the secret `param` the proxy names, split
    /// at its first colon. It is already in the vault from the seed, so
    /// every record and the leak scan treat it as the secret it is; the
    /// driver keeps it for the proxy's challenge and prints nothing.
    fn arm_proxy_credentials(&mut self, program: &Program) -> Result<(), Failure> {
        let Some(name) = program
            .process
            .proxy
            .as_ref()
            .and_then(|proxy| proxy.credentials.as_ref())
        else {
            return Ok(());
        };
        let secret = self.lookup(name).map(Val::render);
        let Some(credentials) = secret
            .as_deref()
            .and_then(webprobe_driver::ProxyCredentials::parse)
        else {
            return Err(Failure::usage(format!(
                "the proxy credential `{name}` is unset or is not `user:password`"
            )));
        };
        self.driver.set_proxy_credentials(credentials);
        Ok(())
    }

    /// Arm the `allow-hosts` guard: each entry rendered (as `base` is)
    /// and judged as a host pattern or origin, before the first page,
    /// so every page the run opens routes every request through it. A
    /// page keeps the guard it was opened under, so a session command
    /// whose guard differs from the one its live pages were opened
    /// under is refused: a `reset` first closes them.
    fn arm_host_guard(&mut self, program: &Program) -> Result<(), Failure> {
        use webprobe_plan::hosts::HostPattern;
        let wanted = if program.allow_hosts.is_empty() {
            None
        } else {
            let mut patterns = Vec::with_capacity(program.allow_hosts.len());
            for written in &program.allow_hosts {
                let rendered = self.interp(written).map_err(|why| {
                    Failure::usage(format!("`allow-hosts {written:?}` does not render: {why}"))
                })?;
                let pattern = HostPattern::parse(&rendered).map_err(|why| {
                    Failure::usage(format!(
                        "`allow-hosts {written:?}` renders to no host pattern or origin: {why}"
                    ))
                })?;
                patterns.push(pattern);
            }
            Some(patterns)
        };
        let current = self
            .driver
            .host_guard()
            .filter(|guard| guard.keeps_hosts())
            .map(|guard| guard.patterns().to_vec());
        if wanted == current {
            return Ok(());
        }
        if self.driver.any_context_open() {
            return Err(Failure::usage(
                "this command's `allow-hosts` differs from the guard the session's live pages were \
                 opened under, and a page keeps its guard: send `reset` first"
                    .to_owned(),
            ));
        }
        self.driver.set_host_guard(wanted.map(|patterns| {
            std::sync::Arc::new(webprobe_driver::hostguard::HostGuard::new(patterns))
        }));
        Ok(())
    }

    /// Arm the challenge solver, once, before the first context. A
    /// run's proxy, with its credential, is what a challenge
    /// task names; neither is ever printed.
    fn arm_solver(&mut self, program: &Program) -> Result<(), Failure> {
        let Some(mut launch) = self.solver.cloned() else {
            return Ok(());
        };
        if let Some(proxy) = program.process.proxy.as_ref() {
            let credential = match proxy.credentials.as_ref() {
                Some(name) => {
                    let credential = self.lookup(name).map(Val::render);
                    if credential
                        .as_deref()
                        .and_then(webprobe_driver::ProxyCredentials::parse)
                        .is_none()
                    {
                        return Err(Failure::usage(format!(
                            "the proxy credential `{name}` is unset or is not `user:password`"
                        )));
                    }
                    credential
                }
                None => None,
            };
            launch.proxy = Some(webprobe_solver::proxy_string(
                &proxy.url,
                credential.as_deref(),
            ));
        }
        self.driver.set_challenge_solver(launch);
        Ok(())
    }

    fn body(&mut self, steps: &[Step]) -> Result<(), Failure> {
        self.sequence(steps)?;
        Ok(())
    }

    /// Run steps until one aborts the sequence; the rest record
    /// `not-run`. Pages and containers run through the same walk.
    fn sequence(&mut self, steps: &[Step]) -> Result<Flow, Failure> {
        let mut aborted = None;
        for step in steps {
            match aborted {
                Some(_) => self.not_run_cause(step, NotRunCause::AbortedPage),
                None => {
                    self.interrupted()?;
                    self.fire_guards()?;
                    match self.one(step) {
                        Ok(Flow::Next) => {}
                        Ok(Flow::Abort(Abort::Miss)) => return Ok(Flow::Abort(Abort::Miss)),
                        Ok(Flow::Abort(reason)) => aborted = Some(reason),
                        Err(failure) => {
                            // The current anonymous page closes on the way
                            // out; a named page meets its context's close.
                            let _ = self.driver.close_page();
                            return Err(failure);
                        }
                    }
                }
            }
        }
        Ok(aborted.map_or(Flow::Next, Flow::Abort))
    }

    /// One page block: a named page opens or is re-entered and stays
    /// live past the block, an anonymous page closes at its end, and a
    /// page with no context around it opens its own implicit one.
    fn page(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Page { name, children, .. } = step else {
            return Ok(Flow::Next);
        };
        let cell_local = self.cell.is_some();
        let name = if cell_local { None } else { name.as_deref() };
        let implicit = self.contexts == 0;
        let started = Instant::now();
        let info = info(step);
        // In a session the default context stays open past the segment:
        // the first implicit page opens it, later ones re-enter it.
        let mut opened = false;
        if implicit
            && !(self.session.as_ref().is_some_and(|m| m.default_context)
                && self.driver.context_live())
        {
            // A page with no context of its own opens an implicit one,
            // whose policy carries the run's process-wide flag and no
            // service-worker stance.
            self.driver
                .set_context_policy(webprobe_driver::ContextPolicy {
                    ignore_https_errors: self.ignore_https_errors,
                    service_workers: None,
                    identity: None,
                });
            // A session's implicit context is the persistent default
            // (opened once, re-entered after); a one-shot run's is a
            // fresh context the page block closes with.
            let outcome = if self.session.is_some() {
                self.driver.open_named_context(None).map(|_| ())
            } else {
                self.driver.open_context(None)
            };
            if let Err(error) = outcome {
                let detail = self.detail(&info);
                return self.failed(error, &info, detail, started);
            }
            opened = true;
        }
        let flow = match self.driver.open_named_page(name) {
            Err(error) => {
                let detail = self.detail(&info);
                self.failed(error, &info, detail, started)
            }
            Ok(_) => {
                self.landed = None;
                // What the last step brought about is judged before the page
                // and its observations go.
                let flow = self
                    .sequence(children)
                    .and_then(|flow| self.fire_guards().map(|()| flow));
                if name.is_none() {
                    if let Err(error) = self.driver.close_page() {
                        let detail = self.detail(&info);
                        return self.failed(error, &info, detail, started);
                    }
                }
                flow
            }
        };
        if implicit && opened && !self.session.as_ref().is_some_and(|m| m.default_context) {
            let closed = self.driver.close_context();
            match (flow, closed) {
                (Ok(flow), Ok(())) => Ok(flow),
                (Ok(_), Err(error)) => {
                    let detail = self.detail(&info);
                    self.failed(error, &info, detail, started)
                }
                (Err(failure), _) => Err(failure),
            }
        } else {
            flow
        }
    }

    /// `close-page <name>`: one named page of the current context ends
    /// early.
    fn close_page_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let Step::ClosePage { name, .. } = step else {
            return Ok(Flow::Next);
        };
        let info = info(step);
        let detail = self.detail(&info);
        match self.driver.close_named_page(name) {
            Ok(()) => {
                let mut detail = detail;
                detail.observed = Some(format!("closed page {name}"));
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// `provider <name> <op>`: a consumer-owned provider call over the
    /// caller-wired transport. The value binds to `as=`; a
    /// well-formed `ok:false` is a step error, an unreachable or
    /// timed-out provider infrastructure.
    fn provider(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Provider {
            provider,
            op,
            inputs,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let mut input = Vec::new();
        for (name, value) in inputs {
            let value = match value {
                KdlValue::String(text) => match self.interp(text) {
                    Ok(text) => serde_json::Value::String(text),
                    Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
                },
                KdlValue::Number(spelled) => serde_json::from_str(spelled)
                    .unwrap_or_else(|_| serde_json::Value::String(spelled.clone())),
                KdlValue::Bool(flag) => serde_json::Value::Bool(*flag),
                KdlValue::Null => serde_json::Value::Null,
                _ => {
                    return self.error_flow(
                        detail,
                        &info,
                        Code::UnsetVariable,
                        "the provider input is not a scalar".to_owned(),
                    );
                }
            };
            input.push((name.clone(), value));
        }
        let Some(host) = self.providers.as_deref_mut() else {
            // Nothing declared this provider and vet let the document
            // through anyway: the call refuses by name, never a value.
            return Err(self.provider_infra(
                detail,
                Code::ProviderUnreachable,
                format!(
                    "the provider `{provider}` cannot be reached: no transport is wired for it"
                ),
            ));
        };
        let via = host.via(provider);
        detail.provider_via = Some(via);
        let call = webprobe_provider::Call {
            provider,
            op,
            input,
            timeout_ms: info.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
            run: &self.runid,
            step: &detail.path,
        };
        let outcome = host.call(call);
        match outcome {
            webprobe_provider::Outcome::Value(value, answer_secret) => {
                let secret = info.secret || answer_secret;
                let value = json_value(&value);
                detail.observed = Some(value.render());
                self.conceal(&info, secret, &value, &mut detail);
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), secret));
                    let source = secret.then_some(SecretSource::Provider);
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            webprobe_provider::Outcome::Failed { code, message } => self.error_flow(
                detail,
                &info,
                Code::ProviderOpFailed,
                format!("the provider answered `{code}`: {message}"),
            ),
            webprobe_provider::Outcome::OpUnknown { op, ops } => self.error_flow(
                detail,
                &info,
                Code::ProviderOpUnknown,
                format!(
                    "the provider declares the ops [{}], and `{op}` is not among them",
                    ops.join(", ")
                ),
            ),
            webprobe_provider::Outcome::Timeout(why) => {
                // A session wait the client cancelled, or that outlived
                // its command's own deadline, ended early: it folds into
                // exactly the failure the step boundary produces, as a
                // cancelled driver wait does.
                self.interrupted()?;
                Err(self.provider_infra(detail, Code::ProviderTimeout, why))
            }
            webprobe_provider::Outcome::Unreachable(why) => {
                Err(self.provider_infra(detail, Code::ProviderUnreachable, why))
            }
        }
    }

    /// An infrastructure failure at a provider step, or at a `secret`
    /// step whose source cannot be reached: the step records its
    /// error, then the failure ends the run by name.
    fn provider_infra(&mut self, mut detail: Detail, code: Code, message: String) -> Failure {
        detail.observed = Some(message.clone());
        detail.duration_ms = Some(0);
        self.record(
            Record::new(Status::Error, None)
                .with_detail(detail)
                .with_code(code),
        );
        Failure::coded(code, message)
    }

    /// `secret "<reference>" as=<name>`: one secret named by reference,
    /// asked of its source where the step stands. The answer is bound
    /// as a secret of the run before the step's record is made, so
    /// every record carries it redacted. A reference the source cannot
    /// resolve fails the step naming the reference and the source kind.
    fn secret(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Secret {
            reference,
            into,
            timeout_ms,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        // The plan refused a reference that fails its grammar, so the
        // program only ever holds one that parses: one that does not is
        // the plan and the run disagreeing, never a document error.
        let parsed = match webprobe_plan::parse_secret(reference) {
            Ok(parsed) => parsed,
            Err(why) => {
                return Err(Failure::infra(format!(
                    "`secret` at line {} passed vet and parses to no source: {why}",
                    info.site.line
                )));
            }
        };
        let declared = match &parsed.source {
            webprobe_plan::SecretSource::Command(name) => self
                .sources
                .and_then(|manifest| manifest.source(name))
                .and_then(|source| source.timeout_ms),
            _ => None,
        };
        let bound = Duration::from_millis(
            timeout_ms
                .or(declared)
                .unwrap_or(webprobe_plan::policy::SECRET_SOURCE_TIMEOUT_MS),
        );
        let source = match parsed.source {
            webprobe_plan::SecretSource::OnePassword => SecretSource::OnePassword,
            webprobe_plan::SecretSource::Env => SecretSource::Env,
            webprobe_plan::SecretSource::Command(_) => SecretSource::Command,
        };
        // A reference is resolved once per walk (a run, or a session
        // command): a second step naming it binds the value the first
        // one had, and the source is not started again.
        let (asked, left) = match self.resolved.get(reference) {
            Some((_, value)) => (Ok(value.clone()), None),
            None => {
                let (answer, left) = self.ask(reference, &parsed, bound);
                if let Ok(value) = &answer {
                    self.resolved
                        .insert(reference.to_owned(), (source, value.clone()));
                }
                (answer, Some(left))
            }
        };
        // What the step did about what its source left behind is said in
        // the record: a limitation where the step's hold has a gap, and
        // the step's own observation where it ended something.
        let left = left.unwrap_or(webprobe_provider::orphans::Left::NONE);
        if !left.held {
            self.declare_limit(Limitation::SecretLeftoverUnheld);
        }
        if left.left > 0 {
            self.declare_limit(Limitation::SecretLeftoverOutlived {
                count: left.left as u64,
            });
        }
        match asked {
            Ok(answer) => {
                let value = Val::Scalar(Scalar::Str(answer));
                if let Some(why) = below_floor(into, &value) {
                    return self.short_secret(detail, &info, started, why);
                }
                let rendered = value.render();
                let mut observed = rendered;
                observed.push_str(&Self::leftover_note(&left));
                detail.observed = Some(observed);
                detail.capture = Some(Capture::new(into.clone(), info.name.clone(), true));
                detail.duration_ms = Some(elapsed_ms(started));
                self.bind(into, value, Some(source));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            // The source ran and did not answer, or answered something
            // that is not a secret: an execution error, recorded on the
            // step, never an infrastructure condition.
            Err((code @ (Code::SecretUnresolved | Code::SecretMalformed), message)) => {
                self.error_flow(detail, &info, code, message)
            }
            Err((code, message)) => {
                self.interrupted()?;
                Err(self.provider_infra(detail, code, message))
            }
        }
    }

    /// Ask one reference's source for its value: the environment
    /// directly, `op` or a declared command as one child under the
    /// run's grant. Every failure names the reference and its kind.
    fn ask(
        &self,
        reference: &str,
        parsed: &webprobe_plan::SecretReference,
        bound: Duration,
    ) -> (
        Result<String, (Code, String)>,
        webprobe_provider::orphans::Left,
    ) {
        let kind = parsed.source.spelling();
        let cap = webprobe_plan::policy::SECRET_ANSWER_MAX_BYTES;
        // A failure before any program ran left nothing behind.
        let failed =
            |failure: (Code, String)| (Err(failure), webprobe_provider::orphans::Left::NONE);
        let outcome = match &parsed.source {
            webprobe_plan::SecretSource::Env => {
                let value = match std::env::var(&parsed.path) {
                    Ok(value) => value,
                    Err(std::env::VarError::NotUnicode(_)) => {
                        return failed((
                            Code::SecretMalformed,
                            format!(
                                "the {kind} source for `{reference}` holds bytes that are \
                                 not UTF-8"
                            ),
                        ));
                    }
                    Err(_) => {
                        return failed((
                            Code::SecretUnresolved,
                            format!(
                                "the {kind} source holds no variable `{}`, so `{reference}` names \
                                 nothing",
                                parsed.path
                            ),
                        ));
                    }
                };
                // A value from the environment is held to what a source's
                // answer is held to: one clean line of at most the ceiling,
                // or nothing.
                if value.len() > cap {
                    return failed((
                        Code::SecretMalformed,
                        format!(
                            "the {kind} source for `{reference}` holds more than the {cap} \
                             bytes a secret may hold"
                        ),
                    ));
                }
                if let Err(why) = webprobe_provider::secret::validate(&value) {
                    return failed((
                        Code::SecretMalformed,
                        format!(
                            "the {kind} source for `{reference}` holds something that is not one \
                             secret: {why}"
                        ),
                    ));
                }
                return (Ok(value), webprobe_provider::orphans::Left::NONE);
            }
            webprobe_plan::SecretSource::OnePassword => {
                let Some(program) = webprobe_provider::secret::op_on_path() else {
                    return failed((
                        Code::SecretUnreachable,
                        format!(
                            "the {kind} source for `{reference}` cannot be run: `op` is on no \
                             PATH entry, so the 1Password CLI is not installed here"
                        ),
                    ));
                };
                let passed: Vec<String> = webprobe_provider::secret::OP_ENV_PASS
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect();
                // The reference is the one thing besides `read` on the
                // command line; the value travels on stdout alone.
                webprobe_provider::secret::answer(
                    match self.launcher() {
                        Ok(launcher) => launcher,
                        Err(failure) => return failed(failure),
                    },
                    webprobe_provider::secret::Request {
                        program: &program,
                        args: vec!["read".to_owned(), reference.to_owned()],
                        env_pass: &passed,
                        cap,
                    },
                    bound,
                )
            }
            webprobe_plan::SecretSource::Command(name) => {
                let Some(declared) = self.sources.and_then(|manifest| manifest.source(name)) else {
                    return failed((
                        Code::SecretUnreachable,
                        format!(
                            "the {kind} source `{name}` is in no manifest the run accepted; vet \
                             refused this document, so the walk never reaches it"
                        ),
                    ));
                };
                webprobe_provider::secret::answer(
                    match self.launcher() {
                        Ok(launcher) => launcher,
                        Err(failure) => return failed(failure),
                    },
                    webprobe_provider::secret::Request {
                        program: &declared.program,
                        args: declared.argv(&parsed.path),
                        env_pass: &declared.env_pass,
                        cap,
                    },
                    bound,
                )
            }
        };
        // A program's answer says what ending its leftovers came to.
        let webprobe_provider::secret::Answer { outcome, left } = outcome;
        let failed = |failure: (Code, String)| (Err(failure), left);
        let noted = |failure: (Code, String)| {
            let note = Self::leftover_note(&left);
            (Err((failure.0, format!("{}{}", failure.1, note))), left)
        };
        match outcome {
            webprobe_provider::secret::Outcome::Value(value) => (Ok(value), left),
            webprobe_provider::secret::Outcome::Refused { exit, cut } => noted((
                Code::SecretUnresolved,
                match exit {
                    // The status is read whatever the output held: text a
                    // source prints before failing is its error, never
                    // its answer, and none of it reaches a message.
                    Some(exit) if exit != 0 => format!(
                        "the {kind} source answered no value for `{reference}`: its command \
                         exited {exit}, which is a signed-out session, no such item or key, no \
                         access to it, or a failure of its own{}",
                        if cut {
                            "; what it had printed was cut when the step ended what it left, \
                             and none of it is its answer"
                        } else {
                            ""
                        }
                    ),
                    // The source exited before its answer was whole: a
                    // process it left still held the output when the step
                    // ended it. What had been printed by then may be all
                    // the answer or the front of more, and the two cannot
                    // be told apart, so none of it is a value.
                    Some(_) if cut => format!(
                        "the {kind} source answered no value for `{reference}`: its command \
                         exited 0 before its answer was whole — a process it left still held the \
                         output when the step ended it, so what had been printed may have been \
                         only part of the answer; none of it is bound"
                    ),
                    Some(_) => format!(
                        "the {kind} source answered no value for `{reference}`: its command \
                         exited 0 having printed nothing"
                    ),
                    None => format!(
                        "the {kind} source answered no value for `{reference}`: its command was \
                         ended by a signal{}",
                        if cut {
                            "; what it had printed was cut when the step ended what it left, \
                             and none of it is its answer"
                        } else {
                            ""
                        }
                    ),
                },
            )),
            webprobe_provider::secret::Outcome::Malformed(why) => noted((
                Code::SecretMalformed,
                format!(
                    "the {kind} source for `{reference}` exited 0 with an answer that is not one \
                     secret: {why}"
                ),
            )),
            webprobe_provider::secret::Outcome::Unreachable(why) => noted((
                Code::SecretUnreachable,
                format!("the {kind} source for `{reference}` is unreachable: {why}"),
            )),
            webprobe_provider::secret::Outcome::Timeout => failed((
                Code::SecretTimeout,
                format!(
                    "the {kind} source for `{reference}` did not answer within its bound of {} \
                     ms, itself or through a process it left holding its output; its whole \
                     process group was then ended{}",
                    bound.as_millis(),
                    Self::leftover_note(&left)
                ),
            )),
        }
    }

    /// What ending what the source left came to, for the step's record
    /// and its every message: how many processes it ended with the
    /// source, and — never passed over in silence — a process the step's
    /// hold cannot reach, or one that would not die.
    fn leftover_note(left: &webprobe_provider::orphans::Left) -> String {
        let mut note = String::new();
        if left.ended > 0 {
            note.push_str(&format!(
                "; the step ended {} process{} the source left behind",
                left.ended,
                if left.ended == 1 { "" } else { "es" }
            ));
        }
        if left.left > 0 {
            note.push_str(&format!("; {} of them would not die", left.left));
        }
        if !left.held {
            note.push_str(
                "; a process the source left in a session of its own is outside this step's \
                 hold on this platform and may have outlived the step",
            );
        }
        note
    }

    /// The launcher a secret source starts under: the run's grant. A
    /// walk no grant backs cannot start one, and says so by name.
    fn launcher(&self) -> Result<&dyn webprobe_provider::subprocess::Launcher, (Code, String)> {
        self.external.ok_or_else(|| {
            (
                Code::SecretUnreachable,
                "no grant backs this walk, so no secret source can be started".to_owned(),
            )
        })
    }

    /// Take the run's HAR, redact it, and land it in the run tree's
    /// `net/` directory. A capture that cannot be taken, redacted or
    /// written fails the run by name: an opt-in capture never ends as
    /// silence.
    fn write_har(&mut self) -> Result<(), Failure> {
        if !self.har {
            return Ok(());
        }
        let mut document = match self.driver.take_har() {
            Ok(document) => document,
            Err(error) => return Err(backend_failure(error)),
        };
        self.vault.redact(&mut document).map_err(|_| {
            Failure::coded(
                Code::RedactionFailed,
                "secret bytes survived redaction".to_owned(),
            )
        })?;
        std::fs::create_dir_all(&self.net).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", self.net.display()),
            )
        })?;
        let path = self.net.join("har.har");
        std::fs::write(&path, document.as_bytes()).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", path.display()),
            )
        })?;
        if !path.is_file() {
            return Err(Failure::coded(
                Code::PersistenceFailed,
                format!("{} did not land", path.display()),
            ));
        }
        let sha256 = crate::input::sha256(document.as_bytes());
        crate::run::record(self.shared, |provenance| provenance.set_har(&sha256))
    }

    /// Land one `axe` step's violation records in the run tree's
    /// `audits/`, redacted like every text artifact. A record file that
    /// cannot be redacted or written fails the run by name: the audit's
    /// per-node evidence never ends as silence.
    fn write_audit(&mut self, records: &serde_json::Value) -> Result<Artifact, Failure> {
        let mut text = records.to_string();
        self.vault.redact(&mut text).map_err(|_| {
            Failure::coded(
                Code::RedactionFailed,
                "secret bytes survived redaction".to_owned(),
            )
        })?;
        text.push('\n');
        self.audit_seq += 1;
        let name = format!("axe-{:04}.json", self.audit_seq);
        let path = self.audits.join(&name);
        std::fs::create_dir_all(&self.audits).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", self.audits.display()),
            )
        })?;
        std::fs::write(&path, text.as_bytes()).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", path.display()),
            )
        })?;
        let sha256 = crate::input::sha256(text.as_bytes());
        Ok(Artifact::new(
            ArtifactKind::Axe,
            path,
            format!("audits/{name}"),
            sha256,
            text.len() as u64,
        )
        .with_media_type(Some("application/json".to_owned())))
    }

    /// Write one `http` answer's body to `net/http-NNNN.body` through the
    /// secret funnel. A body that cannot be redacted or written fails the
    /// run by name: an opt-in save never ends as silence.
    fn write_body(&mut self, body: &str, media_type: Option<String>) -> Result<Artifact, Failure> {
        let mut text = body.to_owned();
        self.vault.redact(&mut text).map_err(|_| {
            Failure::coded(
                Code::RedactionFailed,
                "secret bytes survived redaction".to_owned(),
            )
        })?;
        std::fs::create_dir_all(&self.net).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", self.net.display()),
            )
        })?;
        let body = self.take_body("http");
        std::fs::write(&body.path, text.as_bytes()).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", body.path.display()),
            )
        })?;
        let sha256 = crate::input::sha256(text.as_bytes());
        Ok(Artifact::new(
            ArtifactKind::HttpBody,
            body.path,
            body.rel,
            sha256,
            text.len() as u64,
        )
        .with_media_type(media_type))
    }

    /// The next saved body's names under `net/`: one counter serves
    /// `http` and `fetch`, and a number is taken only when no body of
    /// either kind — whole or partial — holds it. In a session every
    /// segment counts from one again over the same directory, so this,
    /// not the counter, is what keeps a later segment from writing over
    /// an earlier segment's file.
    fn take_body(&mut self, kind: &str) -> Body {
        loop {
            self.body_seq += 1;
            let name = format!("{kind}-{:04}.body", self.body_seq);
            let taken = ["http", "fetch"].iter().any(|other| {
                let whole = self.net.join(format!("{other}-{:04}.body", self.body_seq));
                whole.exists() || std::fs::metadata(format!("{}.partial", whole.display())).is_ok()
            });
            if !taken {
                return Body {
                    rel: format!("net/{name}"),
                    path: self.net.join(&name),
                    partial: self.net.join(format!("{name}.partial")),
                };
            }
        }
    }

    /// When the one-shot run's whole budget (`timeout run-ms`) ends;
    /// `None` for a run without one and for a session's command.
    fn run_deadline(&self) -> Option<Instant> {
        crate::interrupt::lock(self.shared).run_deadline_at
    }

    /// Write the cookies a `cookies save=` read returned to its jar file
    /// under the document root, mode 0600: the one place a run writes a
    /// cookie's value outside the browser, because the document asked
    /// for it. The plan checked the path stays under the root; the
    /// directory it names is checked again once it exists. The file
    /// names when it was saved and the pages the context held, and the
    /// artifact answers with the file's digest as `sha256` and as
    /// `jar_sha256`.
    fn save_jar(
        &mut self,
        path: &str,
        cookies: &[webprobe_driver::CookieRecord],
    ) -> Result<Artifact, Failure> {
        let target = self.root.join(path);
        let failed =
            |why: String| Failure::coded(Code::PersistenceFailed, format!("{path}: {why}"));
        let parent = target
            .parent()
            .ok_or_else(|| failed("names no file".to_owned()))?;
        std::fs::create_dir_all(parent).map_err(|error| failed(error.to_string()))?;
        let real = parent
            .canonicalize()
            .map_err(|error| failed(error.to_string()))?;
        let root = self
            .root
            .canonicalize()
            .map_err(|error| failed(error.to_string()))?;
        if !real.starts_with(&root) {
            return Err(failed("resolves outside the document root".to_owned()));
        }
        let urls = self.driver.page_urls().map_err(backend_failure)?;
        let saved_at = webprobe_lease::now_ms().map_err(|error| failed(error.to_string()))?;
        let bytes = jar::encode(cookies, saved_at, &urls).into_bytes();
        write_private(&target, &bytes).map_err(|error| failed(error.to_string()))?;
        Ok(Artifact::new(
            ArtifactKind::CookieJar,
            target,
            path.to_owned(),
            crate::input::sha256(&bytes),
            bytes.len() as u64,
        )
        .with_media_type(Some("application/json".to_owned())))
    }

    /// One step, counting the required captures that executed: a
    /// required capture site whose own record is `ok` has captured
    /// something, and a run that only declared `purpose extract` is
    /// judged by that count.
    fn one(&mut self, step: &Step) -> Result<Flow, Failure> {
        let written = info(step).timeout_ms.or(self.step_timeout_ms);
        // A block's limit is its own wait's, not the steps' in it.
        let single = step.children().is_none();
        let bound = Duration::from_millis(written.unwrap_or(DEFAULT_TIMEOUT_MS));
        self.driver
            .limit_step(single.then_some(bound), single && written.is_some());
        let flow = self.one_counted(step);
        self.driver.limit_step(None, false);
        let flow = flow.map_err(|failure| self.placed(failure, step))?;
        if std::mem::take(&mut self.forced_abort) && matches!(flow, Flow::Next) {
            return Ok(Flow::Abort(Abort::Error));
        }
        Ok(flow)
    }

    /// A failure that ends the whole run has no step record, so its words
    /// name the step it met: the innermost one, once. A session, which
    /// writes lines of its own around a command, says it itself.
    fn placed(&mut self, mut failure: Failure, step: &Step) -> Failure {
        if self.session.is_some() && self.stopped.is_none() {
            let site = site_of(step);
            self.stopped = Some(Stopped {
                node: name_of(step).to_owned(),
                line: site.line,
                of: site.path.clone(),
            });
        }
        if failure.exit == Exit::Infra
            && self.session.is_none()
            && !std::mem::replace(&mut self.placed, true)
        {
            let site = site_of(step);
            let mut place = format!("`{}` at line {}", name_of(step), site.line);
            if !site.path.starts_with('<') {
                place = format!("{place} of {}", site.path);
            }
            if !failure.message.contains(&place) {
                failure.message = format!("{}, in {place}", failure.message);
            }
        }
        failure
    }

    fn one_counted(&mut self, step: &Step) -> Result<Flow, Failure> {
        if !step.is_required_capture() {
            return self.step(step);
        }
        let before = self.report.steps().len();
        let flow = self.step(step);
        let (node, line) = (name_of(step), site_of(step).line);
        let captured = self.report.steps()[before.min(self.report.steps().len())..]
            .iter()
            .any(|record| {
                record.status() == Status::Ok
                    && record.detail().node == node
                    && record.detail().line == Some(line)
                    && (!matches!(step, Step::Http { .. })
                        || saved_status_is_success(record.detail().observed.as_deref()))
            });
        if captured {
            self.report.captures_executed_add(1);
        }
        flow
    }

    /// One step. Infrastructure failures end the run; step errors are
    /// recorded and abort their sequence; refusals end the run by name.
    fn step(&mut self, step: &Step) -> Result<Flow, Failure> {
        // A read of the browser's own error page would answer as the
        // site's: nothing is there, and no `.error` element either.
        if reads_the_page(step)
            && let Err(why) = self.driver.await_arrival(self.step_bound(&info(step)))
        {
            let info = info(step);
            let detail = self.detail(&info);
            return self.failed(why, &info, detail, Instant::now());
        }
        if reads_the_page(step)
            && let Ok(Some(at)) = self.driver.error_page()
        {
            let info = info(step);
            let detail = self.detail(&info);
            let why = PageError::NavigationFailed(at);
            return self.failed(why, &info, detail, Instant::now());
        }
        match step {
            Step::Unimplemented { name, site, detail } => {
                let form = detail
                    .as_ref()
                    .map_or_else(String::new, |detail| format!(" ({detail})"));
                Err(Failure::coded(
                    Code::DriverUnavailable,
                    format!(
                        "`{name}`{form} at line {} has no step executor yet, so no step runs",
                        site.line
                    ),
                ))
            }
            // No zoom ahead of these: a `goto` is what takes a run off a
            // page that hangs, and `wait-url` what waits out one that goes on.
            Step::Goto { .. } | Step::History { .. } | Step::WaitLoad { .. } => {
                self.driver.open_page().map_err(backend_failure)?;
                self.navigation(step)
            }
            Step::WaitUrl { .. } => {
                self.driver.open_page().map_err(backend_failure)?;
                self.wait(step)
            }
            // These look at the page, so it is zoomed for them where it can
            // be; where it cannot, the next step that reads or acts says so.
            Step::Wait { .. }
            | Step::WaitNetworkIdle { .. }
            | Step::WaitAnimations { .. }
            | Step::WaitFonts { .. }
            | Step::WaitText { .. } => {
                self.driver.open_page().map_err(backend_failure)?;
                let _ = self.driver.keep_up();
                self.wait(step)
            }
            Step::WaitAtLeast { .. } => self.duration_wait(step),
            Step::RetryUntil { .. } => self.retry(step),
            Step::PageRead { .. }
            | Step::ElementRead { .. }
            | Step::HtmlRead { .. }
            | Step::AttrRead { .. }
            | Step::Count { .. }
            | Step::ListRead { .. }
            | Step::StyleRead { .. }
            | Step::BoxRead { .. }
            | Step::OverflowRead { .. }
            | Step::HitTest { .. }
            | Step::ClsRead { .. }
            | Step::StabilityRead { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.read(step)
            }
            Step::StabilityArm { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.stability_arm_step(step)
            }
            Step::Screenshot { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.screenshot_step(step)
            }
            Step::Pixels { .. } => self.pixels_step(step),
            Step::Eval { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.eval_step(step)
            }
            Step::Axe { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.axe_step(step)
            }
            Step::Lighthouse { .. } => self.lighthouse_step(step),
            Step::InitScript { .. } => self.init_script_step(step),
            Step::Expect { .. }
            | Step::ExpectAllMatches { .. }
            | Step::ExpectFields { .. }
            | Step::ExpectOrdered { .. }
            | Step::ExpectSameSet { .. } => self.check(step),
            Step::Click { .. }
            | Step::Fill { .. }
            | Step::Press { .. }
            | Step::Target { .. }
            | Step::Blur { .. }
            | Step::Scroll { .. }
            | Step::Select { .. }
            | Step::Upload { .. }
            | Step::MousePath { .. }
            | Step::Wheel { .. }
            | Step::Mutate { .. }
            | Step::SetAttr { .. }
            | Step::RemoveAttr { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.interaction(step)
            }
            Step::ExpectFocused { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.focus_check(step)
            }
            Step::InFrame { .. } => self.frame(step),
            Step::Let { .. }
            | Step::ConstFrom { .. }
            | Step::ReadFile { .. }
            | Step::Glob { .. }
            | Step::Env { .. } => self.value(step),
            Step::Print { .. } => self.print(step),
            Step::Context {
                name,
                service_workers,
                identity,
                children,
                ..
            } => {
                self.scopes.push(BTreeMap::new());
                self.contexts += 1;
                // The context opens before its first step. A one-shot
                // run closes it after its last step on every way out; a
                // session's named contexts persist past the block to
                // session end, and an unnamed one addresses the default.
                let policy = webprobe_driver::ContextPolicy {
                    ignore_https_errors: self.ignore_https_errors,
                    service_workers: *service_workers,
                    identity: identity.clone(),
                };
                self.driver.set_context_policy(policy);
                let session = self.session.is_some();
                let opened = if session {
                    self.driver.open_named_context(name.as_deref())
                } else {
                    self.driver.open_context(name.as_deref()).map(|()| false)
                };
                let flow = match opened {
                    Err(error) => {
                        let info = info(step);
                        let detail = self.detail(&info);
                        self.failed(error, &info, detail, Instant::now())
                    }
                    Ok(_) => {
                        // What the context's pages raised is judged before
                        // they go.
                        let flow = self
                            .sequence(children)
                            .and_then(|flow| self.fire_guards().map(|()| flow));
                        if session {
                            flow
                        } else {
                            let closed = self.driver.close_context();
                            match (flow, closed) {
                                (Ok(flow), Ok(())) => Ok(flow),
                                (Ok(_), Err(error)) => {
                                    let info = info(step);
                                    let detail = self.detail(&info);
                                    self.failed(error, &info, detail, Instant::now())
                                }
                                (Err(failure), _) => Err(failure),
                            }
                        }
                    }
                };
                self.contexts -= 1;
                self.scopes.pop();
                flow
            }
            Step::Group {
                label, children, ..
            } => {
                if let Some(label) = label {
                    self.groups.push(label.clone());
                }
                let flow = self.sequence(children);
                if label.is_some() {
                    self.groups.pop();
                }
                flow
            }
            Step::If {
                site,
                when,
                then,
                otherwise,
                ..
            } => self.conditional(site, when, then, otherwise),
            Step::Each { .. } => self.each(step),
            Step::Repeat { .. } => self.repeat(step),
            Step::Matrix { .. } => self.matrix(step),
            Step::Include {
                site,
                fragment,
                export,
                inputs,
                children,
            } => self.include(site, fragment, export.as_deref(), inputs, children),
            Step::Page { .. } => self.page(step),
            Step::ClosePage { .. } => self.close_page_step(step),
            Step::Http { .. } => self.http(step),
            Step::Fetch { .. } => self.fetch(step),
            Step::Response { .. } => self.response(step),
            Step::Navigation { .. } => self.navigation_capture(step),
            Step::NoRequest { .. } => self.no_request(step),
            Step::Download { .. } => self.download(step),
            Step::Popup { .. } => self.popup(step),
            // The jar is the context's: it is read with no page open too.
            Step::CookiesRead { .. } => self.read(step),
            Step::StorageRead { .. } | Step::ConsoleRead { .. } => {
                if let Some(flow) = self.ensure_open(step)? {
                    return Ok(flow);
                }
                self.read(step)
            }
            Step::Provider { .. } => self.provider(step),
            Step::Secret { .. } => self.secret(step),
            Step::SetCookie { .. } | Step::ClearCookies { .. } | Step::LoadCookies { .. } => {
                self.jar(step)
            }
            Step::ExtraHeaders { .. }
            | Step::Route { .. }
            | Step::Viewport { .. }
            | Step::Emulate { .. } => self.context_config(step),
        }
    }

    /// The page's target opens before the page's first browser-touching
    /// step, so a page whose steps never reach a driver call never
    /// attaches one. A page already current is left alone, save for what
    /// it keeps across a move of its own: where that cannot be given, the
    /// step fails, and nothing is returned where it can go on.
    fn ensure_open(&mut self, step: &Step) -> Result<Option<Flow>, Failure> {
        self.driver.open_page().map_err(backend_failure)?;
        self.keep_up(step)
    }

    /// See [`Interp::ensure_open`].
    fn keep_up(&mut self, step: &Step) -> Result<Option<Flow>, Failure> {
        let Err(error) = self.driver.keep_up() else {
            return Ok(None);
        };
        let info = info(step);
        let detail = self.detail(&info);
        self.failed(error, &info, detail, Instant::now()).map(Some)
    }

    /// A browser or `http` step's bound: its own `timeout-ms`, else the
    /// header's `timeout step-ms`, else the built-in default.
    fn step_bound(&self, info: &Info) -> Duration {
        let own = Duration::from_millis(
            info.timeout_ms
                .or(self.step_timeout_ms)
                .unwrap_or(DEFAULT_TIMEOUT_MS),
        );
        match self.block_until {
            Some(until) => own.min(
                until
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ),
            None => own,
        }
    }

    /// The steps of a block that waits for what they bring, held to the
    /// block's own `timeout-ms` where it names one.
    fn triggers(&mut self, info: &Info, children: &[Step]) -> Result<Flow, Failure> {
        let before = self.block_until;
        if let Some(ms) = info.timeout_ms {
            let until = Instant::now() + Duration::from_millis(ms);
            self.block_until = Some(before.map_or(until, |outer| outer.min(until)));
        }
        let flow = self.sequence(children);
        self.block_until = before;
        flow
    }

    /// `goto`, `reload`, `back`, `forward` and `wait-load`.
    fn navigation(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let timeout = self.step_bound(&info);
        // What a `goto` asked for: as the document spells it, resolved.
        let mut asked = None;
        let attempted = match step {
            Step::Goto {
                url, wait_until, ..
            } => match self.resolve_url(url) {
                Ok(address) => {
                    // The navigation's own target is internal to the
                    // external guard from here on.
                    self.allow_origin(&address);
                    let went = self.driver.goto(&address, *wait_until, timeout);
                    asked = Some((KdlValue::String(url.clone()), address));
                    went
                }
                Err((code, why)) => {
                    return self.error_flow(detail, &info, code, why);
                }
            },
            Step::History {
                which, wait_until, ..
            } => self.driver.history(*which, *wait_until, timeout),
            Step::WaitLoad { state, .. } => self.driver.wait_load(*state, timeout),
            _ => return Ok(Flow::Next),
        };
        // The solver's lines, each a solve attempt with its outcome or
        // a stop, reach the run's log as soon as the navigation ends.
        crate::solver::log(self.driver.take_solver_log(), &self.vault);
        // The page sent itself on to an address that did not load.
        // A check that cannot be answered says nothing: what the step
        // itself met stands.
        let attempted = attempted.and_then(|()| match self.driver.error_page().unwrap_or(None) {
            Some(why) => Err(PageError::NavigationFailed(why)),
            None => Ok(()),
        });
        match attempted {
            Ok(()) => {
                self.landed = self.driver.page_url().ok();
                self.blank_meant |= self.landed.as_deref() == Some("about:blank");
                if let Step::Goto {
                    capture: Some(into),
                    ..
                } = step
                {
                    if let Ok(url) = self.driver.page_url() {
                        detail.observed = Some(url.clone());
                        detail.capture = Some(Capture::new(into.clone(), "url", info.secret));
                        let source = info.secret.then_some(SecretSource::Capture);
                        self.bind(into, Val::Scalar(Scalar::Str(url)), source);
                    }
                }
                // A document that was sent elsewhere, as to a sign-in,
                // explains what the steps after it miss.
                let mut elsewhere = false;
                if detail.capture.is_none()
                    && let Some((spelled, address)) = &asked
                    && let Ok(url) = self.driver.page_url()
                    && other_document(address, &url)
                {
                    detail.observed = Some(format!("ended at {}", self.shown(&[spelled], url)));
                    elsewhere = true;
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if elsewhere {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            Err(PageError::NavigationFailed(why)) => {
                let why = match asked {
                    Some((spelled, address)) if !why.contains(&address) => {
                        format!("{why} ({})", self.shown(&[&spelled], address))
                    }
                    _ => why,
                };
                self.failed(PageError::NavigationFailed(why), &info, detail, started)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// The condition waits: one poll per driver call, each recording the
    /// ms it took. `wait-fonts` on light holds trivially, which the run
    /// declares beside its verdict.
    fn wait(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let timeout = self.step_bound(&info);
        let attempted = match step {
            Step::Wait { target, state, .. } => match self.interp(target) {
                Ok(target) => self
                    .driver
                    .wait_for(&target, *state, timeout)
                    .and_then(|ms| match state {
                        ElementState::Hidden | ElementState::Detached if self.unopened() => {
                            Err(PageError::LocatorZero(target))
                        }
                        _ => Ok(format!("{} after {ms} ms", state_word(*state))),
                    }),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            Step::WaitNetworkIdle {
                quiet_ms,
                max_inflight,
                ..
            } => self
                .driver
                .wait_network_idle(*quiet_ms, *max_inflight, timeout)
                .map(|ms| format!("network idle for {quiet_ms} ms after {ms} ms")),
            Step::WaitAnimations { within, .. } => {
                let resolved = match within {
                    Some(within) => match self.interp(within) {
                        Ok(within) => Some(within),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    None => None,
                };
                self.driver
                    .wait_animations(resolved.as_deref(), timeout)
                    .map(|ms| format!("animations settled after {ms} ms"))
            }
            Step::WaitFonts { .. } => {
                if self.class == "light" {
                    self.declare_limit(Limitation::WaitFontsTrivialOnLight);
                }
                self.driver
                    .wait_fonts(timeout)
                    .map(|ms| format!("fonts loaded after {ms} ms"))
            }
            Step::WaitText {
                target,
                op,
                expected,
                ..
            } => {
                let (target, expected) = match (self.interp(target), self.interp(expected)) {
                    (Ok(target), Ok(expected)) => (target, expected),
                    (Err(why), _) | (_, Err(why)) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                };
                if let Some(why) = broken_pattern(*op, &expected) {
                    return self.error_flow(detail, &info, Code::PatternInvalid, why);
                }
                let mut last = None;
                loop {
                    self.interrupted()?;
                    let held = match self.driver.read_element(&target, ElementKind::Text) {
                        Ok(text) => {
                            let held = compare(
                                &Scalar::Str(text.clone()),
                                *op,
                                &Scalar::Str(expected.clone()),
                                None,
                            )
                            .unwrap_or(false);
                            last = Some(text);
                            Ok(held)
                        }
                        // An element that is not there yet, or has no
                        // text yet, is what the wait is for.
                        Err(PageError::LocatorZero(_) | PageError::ValueAbsent(_)) => Ok(false),
                        // The page left under the read: the next is read.
                        Err(error)
                            if webprobe_driver::left_behind(&error)
                                && started.elapsed() < timeout =>
                        {
                            Ok(false)
                        }
                        Err(error) => Err(error),
                    };
                    match held {
                        Ok(true) => {
                            let held = format!("{} {expected}", op_spelling(*op));
                            detail.observed = Some(held.clone());
                            break Ok(held);
                        }
                        Ok(false) => {}
                        Err(error) => break Err(error),
                    }
                    if started.elapsed() >= timeout {
                        let saw = match &last {
                            Some(text) => format!(
                                "the last was {:?}",
                                webprobe_report::operand_head(&self.shown(&[], text.clone()))
                            ),
                            None => "nothing matched it".to_owned(),
                        };
                        detail.expected = Some(Expected::new(
                            op_spelling(*op),
                            self.shown(&[], expected.clone()),
                            None,
                        ));
                        detail.observed = last;
                        break Err(PageError::TimedOut(
                            format!(
                                "a text of {target} that `{} {expected}` ({saw})",
                                op_spelling(*op)
                            ),
                            timeout.as_millis() as u64,
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
            Step::WaitUrl { op, expected, .. } => {
                let expected = match self.interp(expected) {
                    Ok(expected) => expected,
                    Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
                };
                if let Some(why) = broken_pattern(*op, &expected) {
                    return self.error_flow(detail, &info, Code::PatternInvalid, why);
                }
                let mut seen = String::new();
                loop {
                    let held = match self.driver.page_url() {
                        Ok(url) => Ok(compare(
                            &Scalar::Str({
                                seen.clone_from(&url);
                                url
                            }),
                            *op,
                            &Scalar::Str(expected.clone()),
                            None,
                        )
                        .unwrap_or(false)),
                        Err(error) => Err(error),
                    };
                    // The address of a page that did not load is no
                    // answer, whether it matches or not.
                    if let Ok(Some(at)) = self.driver.error_page() {
                        break Err(PageError::NavigationFailed(at));
                    }
                    match held {
                        Ok(true) => {
                            detail.observed = Some(format!("{} {expected}", op_spelling(*op)));
                            break Ok(format!("{} {expected}", op_spelling(*op)));
                        }
                        Ok(false) => {}
                        Err(error) => break Err(error),
                    }
                    if started.elapsed() >= timeout {
                        break Err(PageError::TimedOut(
                            format!(
                                "a url that `{} {expected}` (the last was {seen})",
                                op_spelling(*op)
                            ),
                            timeout.as_millis() as u64,
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
            _ => return Ok(Flow::Next),
        };
        match attempted {
            Ok(observed) => {
                detail.observed = Some(observed);
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// The one duration wait: the full stay inside the cap, checked at
    /// every slice so a signal ends it, and a declared elision.
    fn duration_wait(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let Step::WaitAtLeast { ms, reason, .. } = step else {
            return Ok(Flow::Next);
        };
        let stay = Duration::from_millis(*ms);
        while started.elapsed() < stay {
            self.interrupted()?;
            std::thread::sleep(stay.saturating_sub(started.elapsed()).min(SLEEP_SLICE));
        }
        let info = info(step);
        let mut detail = self.detail(&info);
        detail.observed = Some(format!("waited {ms} ms: {reason}"));
        detail.duration_ms = Some(elapsed_ms(started));
        let record = Record::new(Status::Ok, None)
            .with_detail(detail)
            .with_duration(elapsed_ms(started))
            .with_elision(Elision::DurationWait {
                ms: *ms,
                reason: reason.clone(),
            });
        self.record(record);
        Ok(Flow::Next)
    }

    /// `retry-until`: the reads run, then the `until` judgement; the
    /// poll repeats every `every-ms` up to `max` times, and a condition
    /// that never holds inside that bound exhausts it.
    fn retry(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::RetryUntil {
            check,
            every_ms,
            max,
            children,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let mut flow = Flow::Next;
        let mut held = false;
        let mut missed = None;
        let mut last = String::new();
        self.scopes.push(BTreeMap::new());
        for attempt in 1..=*max {
            // Each poll binds afresh, so the frame a held poll leaves
            // holds only what that poll read.
            if let Some(frame) = self.scopes.last_mut() {
                frame.clear();
            }
            self.flow_note(format!(
                "loop retry[{attempt}] of {max} (line {})",
                site_of(step).line
            ));
            self.groups.push(format!("retry[{attempt}]"));
            let outer = self.poll.replace(None);
            let one = self.sequence(children);
            missed = std::mem::replace(&mut self.poll, outer).flatten();
            self.groups.pop();
            match one {
                Ok(next) => flow = next,
                Err(failure) => {
                    self.scopes.pop();
                    return Err(failure);
                }
            }
            let judged = match flow {
                Flow::Abort(Abort::Miss) => {
                    flow = Flow::Next;
                    Ok(false)
                }
                Flow::Abort(Abort::Error) => break,
                Flow::Next => self.judge(check),
            };
            match judged {
                Err((code, why)) => {
                    let row_info = self.cond_info(&check.site, check, "until");
                    let detail = self.detail(&row_info);
                    flow = self.error_flow(detail, &row_info, code, why)?;
                    break;
                }
                Ok(true) => {
                    held = true;
                    break;
                }
                Ok(false) => {
                    if missed.is_none() {
                        last = self.last_judged(check);
                    }
                    let every = Duration::from_millis(*every_ms);
                    let started = Instant::now();
                    while started.elapsed() < every {
                        self.interrupted()?;
                        std::thread::sleep(
                            every.saturating_sub(started.elapsed()).min(SLEEP_SLICE),
                        );
                    }
                }
            }
        }
        let frame = self.scopes.pop().unwrap_or_default();
        if held {
            // The held poll's bindings outlive the loop, secrecy and all.
            self.escape(frame, None);
            let started = Instant::now();
            let row_info = self.cond_info(&check.site, check, "until");
            let detail = self.detail(&row_info);
            self.record(
                Record::new(Status::Ok, Some(Check::RepeatUntil))
                    .with_detail(detail)
                    .with_duration(elapsed_ms(started)),
            );
        } else if matches!(flow, Flow::Next) {
            let row_info = self.cond_info(&check.site, check, "until");
            let detail = self.detail(&row_info);
            let mut why = format!("`until` never held within the retry bound of {max}{last}");
            if let Some(miss) = missed {
                why.push_str(&format!("; the last poll's read missed: {miss}"));
            }
            flow = self.error_flow(detail, &row_info, Code::BoundExhausted, why)?;
        }
        Ok(flow)
    }

    /// The guard tripwires over the observations since the last drain:
    /// one record per firing, `fail` a FAIL and `warn` a warn line.
    /// The external guard rides the same boundary: a request outside
    /// the allowed origins fails the run.
    fn fire_guards(&mut self) -> Result<(), Failure> {
        self.fire_host_guard();
        let mut flood = Flood::default();
        for observed in self.driver.drain_guard_events() {
            let mode = match &observed {
                webprobe_driver::GuardEvent::ConsoleError { .. } => self.guards.console,
                webprobe_driver::GuardEvent::PageError { .. } => self.guards.page_error,
                webprobe_driver::GuardEvent::CspViolation { .. } => self.guards.csp_violation,
                webprobe_driver::GuardEvent::Popup { .. } => popup_mode(self.guards.external),
                webprobe_driver::GuardEvent::Route { .. } => GuardMode::Fail,
                _ => continue,
            };
            let status = match mode {
                GuardMode::Fail => Status::Fail,
                GuardMode::Warn => Status::Warn,
                GuardMode::Off => continue,
            };
            if flood.past(observed.kind(), status) {
                continue;
            }
            let mut detail = Detail::default();
            detail.path = format!("guard/{}", observed.kind());
            detail.node = "guard".to_owned();
            detail.label = Some(observed.kind().to_owned());
            // A guard's path names no step, so the cell is said here.
            let cell = match (self.cell, self.groups.first()) {
                (Some(_), Some(cell)) => format!(" (in {cell})"),
                _ => String::new(),
            };
            let unheard = match observed {
                webprobe_driver::GuardEvent::Popup { .. } => popup_unheard(self.guards.external),
                webprobe_driver::GuardEvent::Route { .. } => ROUTE_PAST,
                _ => "",
            };
            detail.observed = Some(format!(
                "{}: {}{unheard}{cell}",
                observed.kind(),
                observed.message()
            ));
            detail.class = Some(self.class.clone());
            detail.started_ms = started_ms();
            detail.duration_ms = Some(1);
            let mut record = Record::new(status, Some(Check::FailGuard)).with_detail(detail);
            if status == Status::Fail {
                record = record.reporting();
            }
            self.record(record);
        }
        let urls = if matches!(self.guards.external, ExternalMode::Block) {
            self.driver.take_request_urls().map_err(|error| {
                // The guard claims an observation the driver cannot
                // make: infrastructure, never a pass.
                Failure::infra(format!("the external guard's request watch: {error}"))
            })?
        } else {
            // Drained anyway, so the request channel never buffers a
            // whole run; its one error mode names an observation only
            // `block` claims.
            let _ = self.driver.take_request_urls();
            Vec::new()
        };
        if matches!(self.guards.external, ExternalMode::Block) {
            for url in urls {
                let Some(origin) = asked_of(&url) else {
                    continue;
                };
                if self.external_allow.contains(&origin) || flood.past("external", Status::Fail) {
                    continue;
                }
                let mut detail = Detail::default();
                detail.path = "guard/external".to_owned();
                detail.node = "guard".to_owned();
                detail.label = Some("external".to_owned());
                detail.observed = Some(format!("external: {url}"));
                detail.class = Some(self.class.clone());
                detail.started_ms = started_ms();
                detail.duration_ms = Some(1);
                let record = Record::new(Status::Fail, Some(Check::FailGuard))
                    .with_detail(detail)
                    .reporting();
                self.record(record);
            }
        }
        for (kind, status, said) in flood.rest() {
            let mut detail = Detail::default();
            detail.path = format!("guard/{kind}");
            detail.node = "guard".to_owned();
            detail.label = Some(kind.to_owned());
            detail.observed = Some(said);
            detail.class = Some(self.class.clone());
            detail.started_ms = started_ms();
            detail.duration_ms = Some(1);
            let mut record = Record::new(status, Some(Check::FailGuard)).with_detail(detail);
            if status == Status::Fail {
                record = record.reporting();
            }
            self.record(record);
        }
        Ok(())
    }

    /// The `allow-hosts` refusals since the last drain, as records.
    fn fire_host_guard(&mut self) {
        for (name, status, observed) in host_refusals(self.driver) {
            let mut detail = Detail::default();
            detail.path = format!("guard/{name}");
            detail.node = "guard".to_owned();
            detail.label = Some(name.to_owned());
            detail.observed = Some(observed);
            detail.class = Some(self.class.clone());
            detail.started_ms = started_ms();
            detail.duration_ms = Some(1);
            let mut record = Record::new(status, Some(Check::FailGuard)).with_detail(detail);
            if status == Status::Fail {
                record = record.reporting();
            }
            self.record(record);
        }
    }

    /// One more origin the external guard holds internal.
    fn allow_origin(&mut self, url: &str) {
        if let Some(origin) = origin_of(url) {
            self.external_allow.insert(origin);
        }
    }

    /// Declare one run limitation both places a verdict reads it.
    fn declare_limit(&mut self, limit: Limitation) {
        let mut shared = crate::interrupt::lock(self.shared);
        if !shared.limits.contains(&limit) {
            self.report.declare(limit);
            shared.limits.push(limit);
        }
    }

    /// The reads: page, element, attribute, count and list.
    fn read(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let mut source_body: Option<webprobe_driver::SourceBody> = None;
        let attempted = match step {
            Step::PageRead { title, .. } => {
                let read = if *title {
                    self.driver.page_title()
                } else {
                    self.driver.page_url()
                };
                read.map(|value| Val::Scalar(Scalar::Str(value)))
            }
            Step::StorageRead { area, .. } => self
                .driver
                .read_storage(match area.as_str() {
                    "session" => webprobe_kdl::types::StorageArea::Session,
                    _ => webprobe_kdl::types::StorageArea::Local,
                })
                .map(|rows| {
                    Val::List(
                        rows.into_iter()
                            .map(|(key, value)| {
                                Row::Record(vec![
                                    ("key".to_owned(), key),
                                    ("value".to_owned(), value),
                                ])
                            })
                            .collect(),
                    )
                }),
            Step::ConsoleRead { level, pattern, .. } => self.driver.read_console().map(|lines| {
                let wanted = level.map(|level| match level {
                    webprobe_kdl::types::ConsoleLevel::Log => "log",
                    webprobe_kdl::types::ConsoleLevel::Info => "info",
                    webprobe_kdl::types::ConsoleLevel::Warning => "warning",
                    webprobe_kdl::types::ConsoleLevel::Error => "error",
                });
                Val::List(
                    lines
                        .into_iter()
                        .filter(|(line_level, _)| wanted.is_none_or(|wanted| wanted == line_level))
                        .map(|(line_level, text)| {
                            Row::Item(Scalar::Str(format!("{line_level}: {text}")))
                        })
                        .filter(|row| {
                            pattern
                                .as_deref()
                                .is_none_or(|text| row.render().contains(text))
                        })
                        .collect(),
                )
            }),
            Step::CookiesRead {
                name, url, save, ..
            } => {
                let resolved = match url {
                    Some(url) => match self.interp(url) {
                        Ok(url) => Some(url),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    None => None,
                };
                let read = self
                    .driver
                    .read_cookies(name.as_deref(), resolved.as_deref());
                if let (Ok(cookies), Some(save)) = (&read, save) {
                    // The jar's published format gives every cookie a name.
                    let (named, bare): (Vec<_>, Vec<_>) = cookies
                        .iter()
                        .cloned()
                        .partition(|cookie| !cookie.name.is_empty());
                    let artifact = self.save_jar(save, &named)?;
                    if !bare.is_empty() {
                        self.flow_note(format!(
                            "{} cookie(s) without a name left out of {save}",
                            bare.len()
                        ));
                    }
                    detail.artifacts.push(artifact);
                }
                read.map(|cookies| {
                    if name.is_some() {
                        // One named cookie: its record, whole.
                        cookies
                            .first()
                            .map(|cookie| Val::Row(Row::Record(cookie_row(cookie))))
                            .unwrap_or(Val::Scalar(Scalar::Null))
                    } else {
                        Val::List(
                            cookies
                                .iter()
                                .map(|cookie| Row::Record(cookie_row(cookie)))
                                .collect(),
                        )
                    }
                })
            }
            Step::ElementRead { target, kind, .. } => match self.interp(target) {
                Ok(target) => self.driver.read_element(&target, *kind).map(|value| {
                    if *kind != ElementKind::Natural {
                        return Val::Scalar(Scalar::Str(value));
                    }
                    // A natural read answers its own record: the decoded
                    // width and height, field-addressable.
                    match serde_json::from_str::<serde_json::Value>(&value) {
                        Ok(fields) => json_value(&fields),
                        Err(_) => Val::Scalar(Scalar::Str(value)),
                    }
                }),
                Err(why) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::HtmlRead {
                target,
                inner,
                all,
                source,
                shadow,
                ..
            } => {
                if *shadow {
                    self.declare_limit(Limitation::ClosedShadowRootsUnreached);
                }
                if *source {
                    match self.driver.read_source() {
                        Ok(body) => {
                            let text = String::from_utf8_lossy(&body.bytes).into_owned();
                            if std::str::from_utf8(&body.bytes).is_err() && !self.vault.is_empty() {
                                self.declare_limit(Limitation::BinaryArtifactsUnscanned);
                            }
                            source_body = Some(body);
                            Ok(Val::Scalar(Scalar::Str(text)))
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    let resolved = match target {
                        Some(target) => match self.interp(target) {
                            Ok(target) => Some(target),
                            Err(why) => {
                                return self.error_flow(detail, &info, Code::UnsetVariable, why);
                            }
                        },
                        None => None,
                    };
                    let options = webprobe_driver::HtmlOptions {
                        inner: *inner,
                        all: *all,
                        shadow: *shadow,
                    };
                    self.driver
                        .read_html(resolved.as_deref(), options)
                        .map(|parts| {
                            if *all {
                                Val::List(
                                    parts
                                        .into_iter()
                                        .map(|html| Row::Item(Scalar::Str(html)))
                                        .collect(),
                                )
                            } else {
                                Val::Scalar(Scalar::Str(
                                    parts.into_iter().next().unwrap_or_default(),
                                ))
                            }
                        })
                }
            }
            Step::AttrRead { target, name, .. } => {
                let resolved = match (self.interp(target), self.interp(name)) {
                    (Ok(target), Ok(name)) => Ok((target, name)),
                    (Err(why), _) | (_, Err(why)) => Err(why),
                };
                match resolved {
                    Ok((target, name)) => self
                        .driver
                        .read_attr(&target, &name)
                        .map(|value| Val::Scalar(Scalar::Str(value))),
                    Err(why) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                }
            }
            Step::Count { target, .. } => match self.interp(target) {
                Ok(target) => self.driver.count(&target).and_then(|count| match count {
                    0 if self.unopened() => Err(PageError::LocatorZero(target)),
                    _ => Ok(Val::Scalar(Scalar::Str(count.to_string()))),
                }),
                Err(why) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::ListRead {
                target,
                fields,
                limit,
                ..
            } => {
                let filled =
                    |text: &Option<String>| text.as_ref().map(|text| self.interp(text)).transpose();
                let wanted = fields
                    .iter()
                    .map(|field| {
                        Ok(webprobe_driver::ListField {
                            name: field.name.clone(),
                            kind: field.kind,
                            of: filled(&field.of)?,
                            attr_name: filled(&field.attr_name)?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>();
                let wanted = match wanted {
                    Ok(wanted) => wanted,
                    Err(why) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                };
                match self.interp(target) {
                    Ok(target) => match self.driver.read_list(&target, &wanted, *limit) {
                        Ok(rows) if rows.is_empty() && self.unopened() => {
                            Err(PageError::LocatorZero(target))
                        }
                        read => read.map(|rows| {
                            Val::List(rows.into_iter().map(|row| list_row(&wanted, row)).collect())
                        }),
                    },
                    Err(why) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                }
            }
            Step::StyleRead {
                target,
                props,
                pseudo,
                all,
                ..
            } => match self.interp(target) {
                Ok(target) => {
                    // Property names are templates: a custom property's
                    // name is as bindable as any other input.
                    let wanted = match props
                        .iter()
                        .map(|prop| self.interp(prop))
                        .collect::<Result<Vec<_>, _>>()
                    {
                        Ok(wanted) => wanted,
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    };
                    self.driver
                        .read_style(&target, &wanted, pseudo.as_deref(), *all)
                        .map(|rows| {
                            let rows: Vec<Row> = rows.into_iter().map(Row::Record).collect();
                            one_or_all(rows, *all)
                        })
                }
                Err(why) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::BoxRead { target, all, .. } => match self.interp(target) {
                Ok(target) => self.driver.read_box(&target, *all).map(|boxes| {
                    let rows: Vec<Row> = boxes
                        .into_iter()
                        .map(|(x, y, width, height)| {
                            Row::Record(vec![
                                ("x".to_owned(), number(x)),
                                ("y".to_owned(), number(y)),
                                ("width".to_owned(), number(width)),
                                ("height".to_owned(), number(height)),
                            ])
                        })
                        .collect();
                    one_or_all(rows, *all)
                }),
                Err(why) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::OverflowRead { within, .. } => {
                let resolved = match within {
                    Some(within) => match self.interp(within) {
                        Ok(within) => Some(within),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    None => None,
                };
                self.driver
                    .read_overflow_x(resolved.as_deref())
                    .map(|read| {
                        Val::Row(Row::Record(vec![
                            ("scroll-width".to_owned(), read.scroll_width.to_string()),
                            ("client-width".to_owned(), read.client_width.to_string()),
                            ("scroll-height".to_owned(), read.scroll_height.to_string()),
                            ("client-height".to_owned(), read.client_height.to_string()),
                        ]))
                    })
            }
            Step::HitTest { x, y, .. } => {
                let at = match (self.interp(x), self.interp(y)) {
                    (Ok(x), Ok(y)) => match (x.parse::<f64>(), y.parse::<f64>()) {
                        (Ok(x), Ok(y)) => (x, y),
                        _ => {
                            return self.error_flow(
                                detail,
                                &info,
                                Code::OperandInvalid,
                                "the hit-test point is not two numbers".to_owned(),
                            );
                        }
                    },
                    (Err(why), _) | (_, Err(why)) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                };
                self.driver
                    .hit_test(at.0, at.1)
                    .map(|fields| Val::Row(Row::Record(fields)))
            }
            Step::ClsRead { elide, .. } => {
                let mut resolved = Vec::new();
                for locator in elide {
                    match self.interp(locator) {
                        Ok(locator) => resolved.push(locator),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    }
                }
                self.driver
                    .read_cls(&resolved)
                    .map(|score| Val::Row(Row::Record(vec![("cls".to_owned(), number(score))])))
            }
            Step::StabilityRead { elide, .. } => {
                let mut resolved = Vec::new();
                for locator in elide {
                    match self.interp(locator) {
                        Ok(locator) => resolved.push(locator),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    }
                }
                self.driver.read_stability(&resolved).map(|jumps| {
                    Val::List(
                        jumps
                            .into_iter()
                            .map(|jump| {
                                Row::Record(vec![
                                    ("name".to_owned(), jump.name),
                                    ("distance".to_owned(), number(jump.distance)),
                                    (
                                        "frames".to_owned(),
                                        format!("{}-{}", jump.from_frame, jump.to_frame),
                                    ),
                                ])
                            })
                            .collect(),
                    )
                })
            }
            _ => return Ok(Flow::Next),
        };
        match attempted {
            Ok(value) => {
                // A `min=` is the declarer's floor: a result below it is
                // a step error, never a value, and `optional` does not
                // absorb it, since the read found its target.
                if let Some((min, got)) = below_min(step, &value) {
                    // The value is not bound to the secret funnel yet, so
                    // a secret read names the floor and never the count.
                    let message = if info.secret {
                        format!("the `{}` read produced less than `min={min}`", info.name)
                    } else {
                        format!("the `{}` read produced {got}, below `min={min}`", info.name)
                    };
                    return self.error_flow(detail, &info, Code::CaptureBelowMin, message);
                }
                // A read that appends joins the loop's accumulation
                // first: past the bound it fails here, before any
                // capture of this page's rows claims to have bound.
                if let (
                    Step::ListRead {
                        append: Some(append),
                        ..
                    },
                    Val::List(rows),
                ) = (step, &value)
                {
                    if info.secret
                        && let Some(why) = below_floor(&append.to, &value)
                    {
                        return self.short_secret(detail, &info, started, why);
                    }
                    if let Err(message) = self.append_page(append, rows) {
                        return self.error_flow(detail, &info, Code::AppendOverflow, message);
                    }
                }
                let rendered = value.render();
                // An `html` read bound to nothing still prints its value:
                // the inline ceiling bounds that line too.
                if matches!(step, Step::HtmlRead { .. })
                    && info.capture.is_none()
                    && rendered.len() as u64 > webprobe_report::INLINE_CAPTURE_MAX_BYTES
                {
                    let message = format!(
                        "the `html` read holds {} bytes, past the {}-byte ceiling; bind it with \
                         `as=` and `save=#true`",
                        rendered.len(),
                        webprobe_report::INLINE_CAPTURE_MAX_BYTES
                    );
                    return self.error_flow(detail, &info, Code::CaptureTooLargeInline, message);
                }
                detail.observed = Some(match (step, &value) {
                    // Its items hold nothing, so it says what it did: a
                    // row of nulls reads as the page's own content.
                    (Step::ListRead { fields, .. }, Val::List(rows)) if fields.is_empty() => {
                        format!(
                            "{} counted; no `field` names what to read of each",
                            rows.len()
                        )
                    }
                    _ => rendered,
                });
                self.conceal(&info, info.secret, &value, &mut detail);
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    let form = match (step, &source_body) {
                        (Step::HtmlRead { .. }, Some(body)) => Some(capture::Form::Source(body)),
                        (Step::HtmlRead { all: true, .. }, None) => Some(capture::Form::HtmlAll),
                        (Step::HtmlRead { .. }, None) => Some(capture::Form::Html),
                        (Step::ListRead { .. }, _) => Some(capture::Form::List),
                        (Step::PageRead { .. } | Step::AttrRead { .. }, _) => {
                            Some(capture::Form::Text)
                        }
                        (Step::ElementRead { kind, .. }, _) if *kind != ElementKind::Natural => {
                            Some(capture::Form::Text)
                        }
                        _ => None,
                    };
                    if let Some(form) = form {
                        self.settle_capture(
                            &info,
                            &mut detail,
                            into,
                            &form,
                            &value,
                            save_of(step),
                        )?;
                    }
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            Err(error) => {
                // A jar or storage read always yields a value; its one
                // absorbable miss is a named cookie matching other than
                // once, so any other failure here ignores `optional`.
                let absorbable = match step {
                    Step::StorageRead { .. } => false,
                    Step::CookiesRead { .. } => matches!(error, PageError::CookieUnmatched(_, _)),
                    _ => true,
                };
                let info = Info {
                    optional: info.optional && absorbable,
                    ..info
                };
                self.failed(error, &info, detail, started)
            }
        }
    }

    /// The interaction verbs: pointer, keyboard and DOM mutators, each
    /// one driver call whose observed detail names the mechanism it
    /// dispatched through.
    fn interaction(&mut self, step: &Step) -> Result<Flow, Failure> {
        if let Step::Press { keys, on, .. } = step
            && keys.len() > 1
        {
            return self.press_keys(step, keys, on.as_deref());
        }
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        let opens = matches!(
            step,
            Step::Click { .. }
                | Step::Press { .. }
                | Step::Select { .. }
                | Step::Target {
                    which: TargetVerb::Check | TargetVerb::Uncheck | TargetVerb::Tap,
                    ..
                }
        );
        if opens && let Err(error) = self.driver.watch_opening() {
            return self.failed(error, &info, detail, started);
        }
        let attempted = match step {
            Step::Click {
                target,
                button,
                count,
                modifiers,
                ..
            } => match self.interp(target) {
                Ok(target) => {
                    let wait = self.step_bound(&info).min(ACTIONABLE_WAIT);
                    self.driver
                        .click(&target, *button, count.unwrap_or(1), modifiers, wait)
                }
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            Step::Fill { target, value, .. } => match (self.interp(target), self.interp(value)) {
                (Ok(target), Ok(value)) => {
                    let wait = self.step_bound(&info).min(ACTIONABLE_WAIT);
                    let done = self.driver.fill(&target, &value, wait);
                    for held in self.driver.take_held() {
                        self.vault.respell(&value, &held);
                    }
                    done
                }
                (Err(why), _) | (_, Err(why)) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::Press { keys, on, .. } => {
                let on = match on {
                    Some(on) => match self.interp(on) {
                        Ok(on) => Some(on),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    None => None,
                };
                self.driver.press(keys, on.as_deref())
            }
            Step::Target { target, which, .. } => match self.interp(target) {
                Ok(target) => match which {
                    TargetVerb::Hover => self.driver.hover(&target),
                    TargetVerb::Focus => self.driver.focus(&target),
                    TargetVerb::Check => self.driver.check(&target, false),
                    TargetVerb::Uncheck => self.driver.check(&target, true),
                    TargetVerb::Tap => {
                        let wait = self.step_bound(&info).min(ACTIONABLE_WAIT);
                        self.driver.tap(&target, wait)
                    }
                },
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            Step::Blur { .. } => self.driver.blur(),
            Step::Scroll {
                target, x, y, to, ..
            } => {
                let target = match target {
                    Some(target) => match self.interp(target) {
                        Ok(target) => Some(target),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    None => None,
                };
                // Without a layout nothing has an end to scroll to, and a
                // page that loads more as it is scrolled loads nothing.
                if self.class == "light" {
                    self.declare_limit(Limitation::ScrollLazyLoadOnLight);
                }
                self.driver.scroll(webprobe_driver::Scroll {
                    target,
                    x: *x,
                    y: *y,
                    to: *to,
                })
            }
            Step::Select {
                target, option, by, ..
            } => match (self.interp(target), self.interp(option)) {
                (Ok(target), Ok(option)) => {
                    let wait = self.step_bound(&info).min(ACTIONABLE_WAIT);
                    self.driver.select(&target, &option, *by, wait)
                }
                (Err(why), _) | (_, Err(why)) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::Upload {
                site,
                target,
                files,
                ..
            } => {
                let resolved = match self.interp(target) {
                    Ok(target) => target,
                    Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
                };
                let mut paths = Vec::new();
                for file in files {
                    paths.push(self.upload_path(site, &info, file)?);
                }
                self.driver.upload(&resolved, &paths)
            }
            Step::MousePath { target, steps, .. } => match self.interp(target) {
                Ok(target) => self.driver.mouse_path(&target, *steps),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            Step::Wheel { target, dx, dy, .. } => match self.interp(target) {
                Ok(target) => self.driver.wheel(&target, *dx, *dy),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            Step::Mutate { targets, hide, .. } => {
                let mut resolved = Vec::new();
                for target in targets {
                    match self.interp(target) {
                        Ok(target) => resolved.push(target),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    }
                }
                self.driver.mutate(&resolved, *hide)
            }
            Step::SetAttr {
                target,
                name,
                value,
                ..
            } => match (self.interp(target), self.interp(name), self.interp(value)) {
                (Ok(target), Ok(name), Ok(value)) => self.driver.set_attr(&target, &name, &value),
                (Err(why), _, _) | (_, Err(why), _) | (_, _, Err(why)) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::RemoveAttr { target, name, .. } => {
                match (self.interp(target), self.interp(name)) {
                    (Ok(target), Ok(name)) => self.driver.remove_attr(&target, &name),
                    (Err(why), _) | (_, Err(why)) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                }
            }
            _ => return Ok(Flow::Next),
        };
        let attempted = attempted.and_then(|observed| {
            // What the action itself waited counts against the step.
            let left = self.step_bound(&info).saturating_sub(started.elapsed());
            let late = opens && !self.driver.await_opening(left)?;
            Ok((observed, late))
        });
        match attempted {
            Ok((mut observed, late)) => {
                let mut detail = detail;
                if late {
                    observed.push_str(OPENED_LATE);
                }
                // The page asked for something and was refused, or began to
                // save a file: not what the action's name says.
                let refusal = self.driver.take_refused();
                let asked = refusal.is_some();
                observed.push_str(&refusal.unwrap_or_default());
                detail.observed = Some(observed);
                detail.duration_ms = Some(elapsed_ms(started));
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if late {
                    record = record.reporting();
                }
                // An action no person could have done is shown at the
                // ordinary level: what follows it may be judging that.
                if self.driver.take_doubt() || asked {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// A multi-key `press`: one `key[i]` record per key, so a failure
    /// names the exact keystroke; the keys after a failed one are
    /// `not-run`.
    fn press_keys(
        &mut self,
        step: &Step,
        keys: &[String],
        on: Option<&str>,
    ) -> Result<Flow, Failure> {
        let info = info(step);
        let on = match on.map(|on| self.interp(on)).transpose() {
            Ok(on) => on,
            Err(why) => {
                let detail = self.detail(&info);
                return self.error_flow(detail, &info, Code::UnsetVariable, why);
            }
        };
        let total = keys.len();
        for (at, key) in keys.iter().enumerate() {
            let started = Instant::now();
            let mut detail = self.detail(&info);
            detail.path = format!("{}/key[{}]", detail.path, at + 1);
            let focus = if at == 0 { on.as_deref() } else { None };
            let bound = self.step_bound(&info);
            let attempted = self.driver.watch_opening().and_then(|()| {
                let observed = self.driver.press(std::slice::from_ref(key), focus)?;
                Ok(if self.driver.await_opening(bound)? {
                    observed
                } else {
                    observed + OPENED_LATE
                })
            });
            let flow = match attempted {
                Ok(observed) => {
                    detail.observed = Some(format!("{observed} ({}/{total})", at + 1));
                    detail.duration_ms = Some(elapsed_ms(started));
                    self.record(Record::new(Status::Ok, None).with_detail(detail));
                    Flow::Next
                }
                Err(error) => self.failed(error, &info, detail, started)?,
            };
            if let Flow::Abort(why) = flow {
                // A poll miss ends the poll without records, as for
                // every other step.
                if matches!(why, Abort::Miss) {
                    return Ok(flow);
                }
                for rest in at + 1..total {
                    let mut detail = self.detail(&info);
                    detail.path = format!("{}/key[{}]", detail.path, rest + 1);
                    self.record(
                        Record::new(Status::NotRun, None)
                            .with_detail(detail)
                            .with_duration(0)
                            .with_not_run_cause(NotRunCause::AbortedPage),
                    );
                }
                return Ok(Flow::Abort(why));
            }
        }
        Ok(Flow::Next)
    }

    /// `expect-focused`: one driver-read judgement, recorded as a check.
    fn focus_check(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let Step::ExpectFocused {
            target,
            within,
            none,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let info = info(step);
        let detail = self.detail(&info);
        let resolved = match (target, within) {
            (Some(target), _) => match self.interp(target) {
                Ok(target) => Some(target),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            (None, Some(within)) => match self.interp(within) {
                Ok(within) => Some(within),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            _ => None,
        };
        let which = resolved.as_deref();
        let held = self.driver.focused(
            which.filter(|_| target.is_some()),
            which.filter(|_| target.is_none()),
            *none,
        );
        match held {
            Ok(held) => {
                let mut detail = detail;
                detail.observed = Some(if held {
                    if *none { "nothing focused" } else { "true" }.to_owned()
                } else {
                    let wanted = match (target, &resolved) {
                        (Some(_), Some(target)) => format!("the focus on {target}"),
                        (None, Some(within)) => format!("the focus within {within}"),
                        _ => "the focus on an element".to_owned(),
                    };
                    let wanted = if *none { "no focus".to_owned() } else { wanted };
                    detail.expected = Some(Expected::new("expected", wanted, None));
                    self.driver.focus_name()
                });
                let status = if held { Status::Ok } else { Status::Fail };
                self.record(
                    Record::new(status, Some(Check::ExpectFocused))
                        .with_detail(detail)
                        .with_duration(elapsed_ms(started)),
                );
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// `http`: a webprobe-side request bound to the context's jar; its
    /// `Set-Cookie`s write back. Not a browser request: no `Origin`,
    /// no `Sec-Fetch-*`.
    fn http(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Http {
            method,
            url,
            body,
            body_file,
            headers,
            any_status,
            save_body,
            manual_redirect,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let url = match self.resolve_url(url) {
            Ok(url) => url,
            Err((code, why)) => return self.error_flow(detail, &info, code, why),
        };
        let mut sent: Vec<(String, String)> = Vec::new();
        for (name, value) in headers {
            match self.interp(value) {
                Ok(value) => sent.push((name.clone(), value)),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            }
        }
        let payload = match (body, body_file) {
            (Some(body), _) => match self.interp(body) {
                Ok(text) => Some(text.into_bytes()),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            (None, Some(file)) => Some(self.delivered(site_of(step), &info, file)?),
            _ => None,
        };
        // Only the answer's own miss is the `optional`'s to absorb: the
        // jar and its write-back are host defects that always error.
        let strict = Info {
            optional: false,
            ..info.clone()
        };
        let cookies = match self.driver.read_cookies(None, Some(&url)) {
            Ok(cookies) => cookies,
            Err(error) => return self.failed(error, &strict, detail, started),
        };
        if !cookies.is_empty() {
            let jar = cookies
                .iter()
                .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                .collect::<Vec<_>>()
                .join("; ");
            sent.insert(0, ("Cookie".to_owned(), jar));
        }
        let timeout = self.step_bound(&info);
        let cancel = crate::interrupt::lock(self.shared).cancel.clone();
        let answer = match send_http(
            method,
            &url,
            &sent,
            payload.as_deref(),
            Bound {
                step: timeout,
                run: None,
                redirects: if *manual_redirect { 0 } else { FETCH_REDIRECTS },
                cancel: &cancel,
            },
            // Manual, a 3xx is the answer itself, never a failure.
            *any_status,
            Routes {
                host_map: self.host_map,
                front: self.front,
            },
        ) {
            // A redirect that names nowhere is no answer asked for: the
            // transport fails the 4xx and 5xx alone.
            Ok(answer)
                if !*any_status && !*manual_redirect && (300..400).contains(&answer.status) =>
            {
                let why = format!("{method} {url}: HTTP status {}", answer.status);
                if info.optional {
                    return Ok(self.optional_miss(detail, Code::HttpFailed, why, started));
                }
                return self.error_flow_retry(detail, &info, Code::HttpFailed, why, Some(false));
            }
            Ok(answer) => answer,
            Err(_) if cancel.tripped() => return Err(self.cancelled()),
            Err(HttpFailure::Status(why, _)) if info.optional => {
                return Ok(self.optional_miss(detail, Code::HttpFailed, why, started));
            }
            Err(HttpFailure::Status(why, status)) => {
                let retry = status_retryable(u64::from(status));
                let why = format!("{why} (`capture=#true` keeps such an answer)");
                return self.error_flow_retry(detail, &info, Code::HttpFailed, why, Some(retry));
            }
            Err(HttpFailure::Other(why, retry)) => {
                return self.error_flow_retry(detail, &info, Code::HttpFailed, why, Some(retry));
            }
        };
        for raw in &answer.set_cookies {
            let written = self.driver.write_cookie(&set_cookie_of(&url, raw));
            if let Err(error) = written {
                return self.failed(error, &strict, detail, started);
            }
        }
        let mut observed = answered(&info, answer.status, &answer.url);
        if !answer.set_cookies.is_empty() {
            observed.push_str(&format!(" (+{} cookie(s))", answer.set_cookies.len()));
        }
        if *save_body {
            let media_type = answer
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .map(|(_, value)| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            // The artifact is the redacted text; a body that is no text
            // cannot be redacted, so it is never written: `fetch` keeps
            // bytes as served.
            let Some(text) = answer.body.as_deref() else {
                let why = format!(
                    "{method} {url}: save-body keeps a text body, and this one is not UTF-8; \
                     fetch keeps a body's bytes"
                );
                return self.error_flow_retry(detail, &info, Code::HttpFailed, why, Some(false));
            };
            let artifact = self.write_body(text, media_type)?;
            detail.artifacts.push(artifact);
        }
        // A body that parses as JSON is also field-addressable as
        // `${name.json.<field>}`; any other body leaves `json` unbound,
        // so a field read of it names the absence instead of guessing.
        // A body that is not UTF-8 binds no `body` either: its facts are
        // `bytes` and `head-hex`.
        let json = answer
            .body
            .as_deref()
            .and_then(json_body)
            .map(|parsed| ("json".to_owned(), json_value(&parsed)));
        let text = answer
            .body
            .as_ref()
            .map(|body| ("body".to_owned(), Val::Scalar(Scalar::Str(body.clone()))));
        let value = Val::Namespace(
            json.into_iter()
                .chain(text)
                .chain(vec![
                    (
                        "status".to_owned(),
                        Val::Scalar(Scalar::Str(answer.status.to_string())),
                    ),
                    (
                        "url".to_owned(),
                        Val::Scalar(Scalar::Str(answer.url.clone())),
                    ),
                    (
                        "bytes".to_owned(),
                        Val::Scalar(Scalar::Str(answer.bytes.to_string())),
                    ),
                    (
                        "head-hex".to_owned(),
                        Val::Scalar(Scalar::Str(answer.head_hex.clone())),
                    ),
                    (
                        "headers".to_owned(),
                        Val::Namespace(
                            answer
                                .headers
                                .iter()
                                .map(|(name, value)| {
                                    (name.clone(), Val::Scalar(Scalar::Str(value.clone())))
                                })
                                .collect(),
                        ),
                    ),
                ])
                .collect(),
        );
        detail.observed = Some(observed);
        self.conceal(&info, info.secret, &value, &mut detail);
        if let Some(into) = info.capture.as_deref() {
            detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
            let source = info.secret.then_some(SecretSource::Capture);
            if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                detail.capture = None;
                return self.short_secret(detail, &info, started, why);
            }
            self.bind(into, value, source);
            self.note_answer(into);
        }
        detail.duration_ms = Some(elapsed_ms(started));
        let reporting = info.show != SchemaShow::None;
        if reporting {
            detail.show = Some(show_report(info.show));
        }
        let mut record = Record::new(Status::Ok, None).with_detail(detail);
        if reporting {
            record = record.reporting();
        }
        self.record(record);
        Ok(Flow::Next)
    }

    /// `fetch "<url>" as=<name>`: one GET whose body is streamed to the
    /// run tree as a file, byte-exact — never decoded, redacted or
    /// scanned, since it is the body as served, for a caller that wants
    /// the file and not a reading. Only a 200 answer that is whole and
    /// within the ceiling becomes a file; anything else leaves no file.
    ///
    /// The step walks its own redirects, at most [`FETCH_REDIRECTS`], so
    /// that it decides per hop what may leave the URL the document named:
    /// the jar's cookie and `Authorization` follow a redirect to the same
    /// origin — scheme, host and port — or to a subdomain of its host on
    /// its scheme and port (the jar alone decides which cookies match a
    /// hop), the other `header` children follow one to the same origin
    /// only, and nothing follows one to another origin — the record
    /// names what a redirect dropped.
    fn fetch(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Fetch {
            url,
            headers,
            max_bytes,
            into,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let url = match self.resolve_url(url) {
            Ok(url) => url,
            Err((code, why)) => return self.error_flow(detail, &info, code, why),
        };
        let mut declared: Vec<(String, String)> = Vec::new();
        for (name, value) in headers {
            match self.interp(value) {
                Ok(value) => declared.push((name.clone(), value)),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            }
        }
        // One bound for the whole step, the shorter of its own and what
        // is left of the run's: every hop's transport timeouts are cut to
        // it, so a silent origin or a body that outlives `run-ms` ends
        // the step there, never by hanging.
        let deadline = started + self.step_bound(&info);
        let run_deadline = self.run_deadline();
        let left = || {
            let step = deadline.saturating_duration_since(Instant::now());
            match run_deadline {
                None => step,
                Some(at) => step.min(at.saturating_duration_since(Instant::now())),
            }
        };
        let routes = Routes {
            host_map: self.host_map,
            front: self.front,
        };
        let cancel = crate::interrupt::lock(self.shared).cancel.clone();
        let mut current = url.clone();
        let mut hops = 0u32;
        let mut exhausted = false;
        let mut dropped: Vec<String> = Vec::new();
        // Whether the hop the document named carried a jar cookie, and
        // whether the one that answered did.
        let mut named_cookie = false;
        let mut landed_cookie;
        let mut head = loop {
            let (same_host, same_site) = hop_relation(&url, &current);
            let mut sent: Vec<(String, String)> = Vec::new();
            for (name, value) in &declared {
                let follows = if hops == 0 {
                    true
                } else if name.eq_ignore_ascii_case("authorization") {
                    same_site
                } else {
                    same_host
                };
                if follows {
                    sent.push((name.clone(), value.clone()));
                } else if !dropped.iter().any(|held| held == name) {
                    dropped.push(name.clone());
                }
            }
            // The fetch shares the context's jar, hop by hop: the jar
            // alone decides which of its cookies match a hop's URL. A
            // hop to another host than the document named is not asked
            // for one: the session never leaves the site it was given
            // for, whatever a jar would answer.
            let cookies = if hops == 0 || same_site {
                match self.driver.read_cookies(None, Some(&current)) {
                    Ok(cookies) => cookies,
                    Err(error) => return self.failed(error, &info, detail, started),
                }
            } else {
                Vec::new()
            };
            landed_cookie = !cookies.is_empty();
            if hops == 0 {
                named_cookie = landed_cookie;
            }
            if !cookies.is_empty() {
                let jar = cookies
                    .iter()
                    .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                    .collect::<Vec<_>>()
                    .join("; ");
                sent.insert(0, ("Cookie".to_owned(), jar));
            }
            self.interrupted()?;
            let head = match open_http(
                "GET",
                &current,
                &sent,
                None,
                Bound {
                    step: left(),
                    run: None,
                    redirects: 0,
                    cancel: &cancel,
                },
                true,
                routes,
            ) {
                Ok(head) => head,
                // The transport's own bound and the run's end together:
                // the run's says why.
                Err(_) if run_deadline.is_some_and(|at| Instant::now() >= at) => {
                    return Err(Failure::run_timeout());
                }
                Err(_) if cancel.tripped() => return Err(self.cancelled()),
                Err(HttpFailure::Status(why, status)) => {
                    let retry = status_retryable(u64::from(status));
                    return self.error_flow_retry(
                        detail,
                        &info,
                        Code::HttpFailed,
                        why,
                        Some(retry),
                    );
                }
                Err(HttpFailure::Other(why, retry)) => {
                    return self.error_flow_retry(
                        detail,
                        &info,
                        Code::HttpFailed,
                        why,
                        Some(retry),
                    );
                }
            };
            // A cookie an answer sets is the answering URL's, written
            // before the next hop reads the jar.
            for raw in &head.set_cookies {
                let written = self.driver.write_cookie(&set_cookie_of(&current, raw));
                if let Err(error) = written {
                    return self.failed(error, &info, detail, started);
                }
            }
            let location = matches!(head.status, 301 | 302 | 303 | 307 | 308)
                .then(|| {
                    head.headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                        .map(|(_, value)| value.trim().to_owned())
                })
                .flatten();
            match location {
                Some(location) if hops < FETCH_REDIRECTS => {
                    current = match resolve_location(&current, &location) {
                        Ok(next) => next,
                        Err(why) => {
                            let message = format!(
                                "GET {current}: the redirect's Location {location:?} {why}"
                            );
                            return self.error_flow_retry(
                                detail,
                                &info,
                                Code::HttpFailed,
                                message,
                                Some(false),
                            );
                        }
                    };
                    hops += 1;
                }
                // One redirect past the bound: the answer is judged by
                // its status, and nothing follows it.
                Some(_) => {
                    exhausted = true;
                    break head;
                }
                None => break head,
            }
        };
        let status = head.status;
        let landed = current;
        if status != 200 {
            let why = if exhausted {
                format!(
                    "GET {landed}: HTTP status {status} after {hops} redirects; no more are \
                     followed"
                )
            } else {
                format!("GET {landed}: HTTP status {status}")
            };
            // A loop of redirects is not a state a re-run changes.
            let retry = !exhausted && status_retryable(status);
            return self.error_flow_retry(detail, &info, Code::HttpFailed, why, Some(retry));
        }
        // The answer's declared length is judged before a byte is read
        // and again after: past the ceiling, nothing is written; other
        // than what arrived, the body is not whole.
        let framing = head.framing();
        let declared_length = head.content_length();
        if declared_length.is_some_and(|declared| declared > *max_bytes) {
            let why = format!(
                "GET {url} declares a body of {} bytes, past its ceiling of {} bytes; no \
                 file is kept",
                declared_length.unwrap_or_default(),
                *max_bytes
            );
            return self.error_flow(detail, &info, Code::FetchTooLarge, why);
        }
        let head_bytes = head.head_bytes;
        let answer_headers = std::mem::take(&mut head.headers);
        let media_type = content_type_of(&answer_headers);
        std::fs::create_dir_all(&self.net).map_err(|error| net_unwritable(&self.net, error))?;
        let body = self.take_body("fetch");
        let failed = |what: &str, error: std::io::Error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {what}: {error}", body.partial.display()),
            )
        };
        let (total, sha256) = {
            // From here to its naming the file is a partial: registered,
            // so a signal ends the run without it, whichever way this
            // scope is left.
            let _partial = Partial::arm(self.shared, &body.partial);
            let reader = body_reader(head.body, &cancel);
            let (outcome, received) =
                stream_body(reader, declared_length, &body.partial, *max_bytes);
            crate::meters::http_received(head_bytes as u64 + received);
            match outcome {
                Streamed::Whole { bytes, sha256 } => {
                    // A file is named only once a record names it: a run
                    // that ended while the body streamed leaves none
                    // under the final name.
                    self.interrupted()?;
                    std::fs::rename(&body.partial, &body.path)
                        .map_err(|error| failed("naming", error))?;
                    (bytes, sha256)
                }
                Streamed::TooLarge { declared } => {
                    std::fs::remove_file(&body.partial)
                        .map_err(|error| failed("removing", error))?;
                    let why = match declared {
                        Some(declared) => format!(
                            "GET {url} declares a body of {declared} bytes, past its ceiling of {} \
                             bytes; no file is kept",
                            *max_bytes
                        ),
                        None => format!(
                            "GET {url} answers a body past its ceiling of {} bytes; the partial \
                             file is removed",
                            *max_bytes
                        ),
                    };
                    return self.error_flow(detail, &info, Code::FetchTooLarge, why);
                }
                Streamed::Broken(why) => {
                    std::fs::remove_file(&body.partial)
                        .map_err(|error| failed("removing", error))?;
                    // A cut at the run's deadline or a cancellation is
                    // that failure, not the body's.
                    self.interrupted()?;
                    let message = format!("GET {url}: the body is not whole: {why}");
                    return self.error_flow_retry(
                        detail,
                        &info,
                        Code::FetchIncomplete,
                        message,
                        Some(true),
                    );
                }
                Streamed::Unwritable(error) => return Err(failed("writing", error)),
            }
        };
        let artifact = Artifact::new(
            ArtifactKind::FetchBody,
            body.path.clone(),
            body.rel.clone(),
            sha256.clone(),
            total,
        )
        .with_media_type(media_type.clone());
        let mut observed = format!("{status} {landed} ({total} bytes)");
        if !dropped.is_empty() || (named_cookie && !landed_cookie) {
            let mut names = dropped.clone();
            if named_cookie && !landed_cookie {
                names.push("the jar's cookie".to_owned());
            }
            observed.push_str(&format!(
                "; a redirect to another origin dropped {}",
                names.join(", ")
            ));
        }
        if framing == Framing::CloseDelimited {
            observed
                .push_str("; the answer declared no length, so the body's length is not verified");
        }
        detail.observed = Some(observed);
        detail.artifacts.push(artifact);
        detail.capture = Some(
            Capture::new(into.clone(), info.name.clone(), false).described(
                total,
                media_type.clone(),
                None,
            ),
        );
        // The name binds the file's facts and never its bytes: there is
        // no `body` to read.
        let scalar = |text: &str| Val::Scalar(Scalar::Str(text.to_owned()));
        let mut fields: Vec<(String, Val)> = vec![
            ("status".to_owned(), scalar(&status.to_string())),
            ("url".to_owned(), scalar(&landed)),
            ("path".to_owned(), scalar(&body.path.to_string_lossy())),
            ("rel".to_owned(), scalar(&body.rel)),
            ("sha256".to_owned(), scalar(&sha256)),
            ("bytes".to_owned(), scalar(&total.to_string())),
            ("framing".to_owned(), scalar(framing.spelling())),
        ];
        // The file's first bytes, for a signature check: read back from
        // the file the record names, never from the stream.
        let head = {
            use std::io::Read as _;
            let mut head = Vec::with_capacity(HEAD_HEX_BYTES);
            std::fs::File::open(&body.path)
                .and_then(|file| file.take(HEAD_HEX_BYTES as u64).read_to_end(&mut head))
                .map_err(|error| failed("reading back", error))?;
            head
        };
        fields.push(("head-hex".to_owned(), scalar(&hex_head(&head))));
        if let Some(media_type) = &media_type {
            fields.push((
                "content-type".to_owned(),
                Val::Scalar(Scalar::Str(media_type.clone())),
            ));
        }
        let headers: BTreeMap<String, Val> = answer_headers
            .iter()
            .map(|(name, value)| (name.clone(), scalar(value)))
            .collect();
        fields.push(("headers".to_owned(), Val::Namespace(headers)));
        self.bind(into, Val::Namespace(fields.into_iter().collect()), None);
        detail.duration_ms = Some(elapsed_ms(started));
        self.record(Record::new(Status::Ok, None).with_detail(detail));
        Ok(Flow::Next)
    }
    /// `response`: arm capture, run the children that trigger the
    /// request, then read the first matching response back.
    fn response(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Response {
            pattern,
            method,
            children,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        if let Some(flow) = self.ensure_open(step)? {
            return Ok(flow);
        }
        let pattern = match self.url_pattern(pattern, false) {
            Ok(pattern) => pattern,
            Err((code, why)) => return self.error_flow(detail, &info, code, why),
        };
        let strict = Info {
            optional: false,
            ..info.clone()
        };
        if let Err(error) = self.driver.arm_response() {
            return self.failed(error, &strict, detail, started);
        }
        let flow = self.triggers(&info, children);
        if !matches!(flow, Ok(Flow::Next)) {
            self.driver.disarm(webprobe_driver::Armed::Response);
            return flow;
        }
        let timeout = self.step_bound(&info);
        let read = self
            .driver
            .take_response(&pattern, method.as_deref(), timeout);
        match read {
            Ok(answer) => {
                let mut detail = detail;
                let mut said = answered(&info, answer.status, &answer.url);
                if let Err(why) = &answer.body {
                    said.push_str(&format!(" (its body could not be read: {why})"));
                }
                detail.observed = Some(said);
                let body = answer.body.as_ref().ok();
                // As on `http`: the headers by lower-case name, and a
                // body that parses as JSON field-addressable as `json`.
                let json = body
                    .and_then(|body| json_body(body))
                    .map(|parsed| ("json".to_owned(), json_value(&parsed)));
                let body =
                    body.map(|body| ("body".to_owned(), Val::Scalar(Scalar::Str(body.clone()))));
                let headers = answer
                    .headers
                    .iter()
                    .map(|(name, value)| (name.clone(), Val::Scalar(Scalar::Str(value.clone()))))
                    .collect();
                let value = Val::Namespace(
                    json.into_iter()
                        .chain(body)
                        .chain(vec![
                            (
                                "status".to_owned(),
                                Val::Scalar(Scalar::Str(answer.status.to_string())),
                            ),
                            (
                                "url".to_owned(),
                                Val::Scalar(Scalar::Str(answer.url.clone())),
                            ),
                            ("headers".to_owned(), Val::Namespace(headers)),
                        ])
                        .collect(),
                );
                self.conceal(&info, info.secret, &value, &mut detail);
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.bind(into, value, source);
                    self.note_answer(into);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            // No matching response within the bound is the verb's own
            // miss; a body that never finished loading is not.
            Err(PageError::ResponseUnmatched(pattern, note)) => {
                // The page chose the address, and its length.
                let note = webprobe_report::operand_head(&self.shown(&[], note)).into_owned();
                let error = PageError::ResponseUnmatched(pattern, note);
                self.failed(error, &info, detail, started)
            }
            Err(error) => self.failed(error, &strict, detail, started),
        }
    }

    /// `navigation`: arm a request watch, run the children, then take
    /// the first main-document request that matches the pattern, which
    /// is how a click on a `mailto:` link, handed to another
    /// application, is seen. It binds the URL.
    fn navigation_capture(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Navigation {
            pattern, children, ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        if let Some(flow) = self.ensure_open(step)? {
            return Ok(flow);
        }
        let pattern = match self.url_pattern(pattern, true) {
            Ok(pattern) => pattern,
            Err((code, why)) => return self.error_flow(detail, &info, code, why),
        };
        let strict = Info {
            optional: false,
            ..info.clone()
        };
        if let Err(error) = self.driver.arm_requests() {
            return self.failed(error, &strict, detail, started);
        }
        let flow = self.triggers(&info, children);
        if !matches!(flow, Ok(Flow::Next)) {
            self.driver.disarm(webprobe_driver::Armed::Requests);
            return flow;
        }
        let timeout = self.step_bound(&info);
        match self
            .driver
            .watch_requests(&pattern, None, Some("document"), timeout)
        {
            Ok(Some(request)) => {
                let mut detail = detail;
                detail.observed = Some(request.url.clone());
                let url = Val::Scalar(Scalar::Str(request.url.clone()));
                self.conceal(&info, info.secret, &url, &mut detail);
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    let value = Val::Scalar(Scalar::Str(request.url));
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            // No main-document request matched within the bound: the
            // verb's own miss, as a popup that never opened is.
            Ok(None) => self.failed(
                PageError::TimedOut(
                    format!("a navigation to {pattern}"),
                    timeout.as_millis() as u64,
                ),
                &info,
                detail,
                started,
            ),
            Err(error) => self.failed(error, &strict, detail, started),
        }
    }

    /// A URL pattern as the step uses it, or why it can match nothing.
    fn url_pattern(&self, pattern: &str, handed: bool) -> Result<String, (Code, String)> {
        let pattern = self
            .interp(pattern)
            .map_err(|why| (Code::UnsetVariable, why))?;
        match webprobe_plan::urls::unmatchable(&pattern, handed) {
            Some(why) => Err((Code::PatternInvalid, why)),
            None => Ok(pattern),
        }
    }

    /// `expect-no-request`: arm a request watch, run the children,
    /// then keep watching for the window. One counted check: it holds
    /// where no request matching the pattern (and method and type)
    /// was sent from the arm to the window's end; a match fails it at
    /// once, naming the request.
    fn no_request(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::NoRequest {
            pattern,
            method,
            kind,
            within_ms,
            children,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        if let Some(flow) = self.ensure_open(step)? {
            return Ok(flow);
        }
        let pattern = match self.url_pattern(pattern, false) {
            Ok(pattern) => pattern,
            Err((code, why)) => return self.error_flow(detail, &info, code, why),
        };
        if let Err(error) = self.driver.arm_requests() {
            return self.failed(error, &info, detail, started);
        }
        let flow = self.sequence(children);
        if !matches!(flow, Ok(Flow::Next)) {
            self.driver.disarm(webprobe_driver::Armed::Requests);
            return flow;
        }
        let window = Duration::from_millis(*within_ms);
        let seen =
            match self
                .driver
                .watch_requests(&pattern, method.as_deref(), kind.as_deref(), window)
            {
                Ok(seen) => seen,
                Err(error) => return self.failed(error, &info, detail, started),
            };
        let filter = [method.as_deref(), kind.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let wanted = if filter.is_empty() {
            format!("no request to {pattern} within {within_ms} ms")
        } else {
            format!("no {filter} request to {pattern} within {within_ms} ms")
        };
        detail.expected = Some(Expected::new("expected", wanted, None));
        // Light loads no frame's document, nor what one would ask for.
        let frames = if seen.is_none() && self.class == "light" {
            self.driver.count("css=iframe[src]").unwrap_or(0)
        } else {
            0
        };
        let unheard = self.driver.unheard();
        let tabs = unheard.tabs;
        detail.observed = Some(match &seen {
            Some(request) => format!("{} {}", request.method, request.url),
            None if tabs > 0 => format!(
                "none ({tabs} tab(s) the page opened came to no address, and an attached \
                 browser does not tell which they went to)"
            ),
            None if unheard.frames > 0 => format!(
                "none ({} frame(s) of another site left, and the browser does not tell what one \
                 asks for as it goes)",
                unheard.frames
            ),
            None if frames > 0 => {
                format!("none (light loads no frame, and the page has {frames}: run it on full)")
            }
            None if self.class == "light" && pattern.starts_with("ws") => {
                "none (light tells of no WebSocket: run it on full)".to_owned()
            }
            // No light page asks for these, so none is no news.
            None if self.class == "light" && unasked_on_light(kind.as_deref()) => {
                "none (light asks for no image or font and sends no beacon: run it on \
                 full if one is meant)"
                    .to_owned()
            }
            None => "none".to_owned(),
        });
        let status = if seen.is_none() {
            Status::Ok
        } else {
            Status::Fail
        };
        self.record(
            Record::new(status, Some(Check::Expect))
                .with_detail(detail)
                .with_duration(elapsed_ms(started)),
        );
        Ok(Flow::Next)
    }

    /// `download`: arm the watch, run the children that begin the
    /// download, then take the file once it completes.
    fn download(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Download { children, .. } = step else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        if let Some(flow) = self.ensure_open(step)? {
            return Ok(flow);
        }
        let strict = Info {
            optional: false,
            ..info.clone()
        };
        if let Err(error) = self.driver.arm_download(self.downloads.clone()) {
            return self.failed(error, &strict, detail, started);
        }
        let flow = self.triggers(&info, children);
        if !matches!(flow, Ok(Flow::Next)) {
            self.driver.disarm(webprobe_driver::Armed::Download);
            return flow;
        }
        // A limit the document sets holds; the built-in one is for a click
        // that brings no file.
        let firm = info.timeout_ms.or(self.step_timeout_ms).is_some();
        let timeout = self.step_bound(&info);
        match self.driver.take_download(timeout, firm) {
            Ok(path) => {
                let path = self.unnamed(path);
                let mut detail = detail;
                let shown = path.display().to_string();
                detail.observed = Some(shown.clone());
                let meta = self.driver.take_download_info();
                match std::fs::read(&path) {
                    Ok(bytes) => {
                        let file = self.kept_file(&path, &bytes, meta.url, meta.suggested_name);
                        detail.artifacts.push(file);
                    }
                    Err(error) => {
                        return Err(Failure::coded(
                            Code::PersistenceFailed,
                            format!("{}: {error}", path.display()),
                        ));
                    }
                }
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    let value = Val::Scalar(Scalar::Str(shown));
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            // The download not completing within the bound, or the
            // browser canceling it, is the verb's own miss.
            Err(error @ (PageError::TimedOut(_, _) | PageError::DownloadFailed(_))) => {
                self.failed(error, &info, detail, started)
            }
            Err(error) => self.failed(error, &strict, detail, started),
        }
    }

    /// Files the run's pages saved in an attached browser with no
    /// `download` step to take them: each one a record of its own.
    fn saved_files(&mut self) -> Result<(), Failure> {
        let (files, gone) = self.driver.settle_files();
        // A browser of the run's own keeps what no `download` awaited there
        // too.
        if files.is_empty()
            && let Ok(kept) = std::fs::read_dir(&self.downloads)
        {
            for file in kept.flatten() {
                self.unnamed(file.path());
            }
        }
        for mut file in files {
            file.kept = file.kept.map(|path| self.unnamed(path));
            let mut detail = Detail::default();
            detail.node = "download".to_owned();
            detail.path = "page/saved-file".to_owned();
            detail.class = Some(self.class.clone());
            detail.started_ms = started_ms();
            detail.observed = Some(match &file.kept {
                Ok(path) => path.display().to_string(),
                Err(why) => format!("{:?} is not among the run's files: {why}", file.name),
            });
            if let Ok(path) = &file.kept
                && let Ok(bytes) = std::fs::read(path)
            {
                detail.artifacts.push(self.kept_file(
                    path,
                    &bytes,
                    file.url.clone(),
                    Some(file.name.clone()),
                ));
            }
            let record = match file.kept {
                Ok(_) => Record::new(Status::Ok, None),
                Err(_) => Record::new(Status::Warn, None).with_code(Code::DownloadFailed),
            };
            self.record(record.with_detail(detail).reporting());
        }
        gone.map_or(Ok(()), |error| Err(backend_failure(error)))
    }

    /// The file under a name that gives no secret away, where its own does:
    /// the page chose it.
    fn unnamed(&self, path: PathBuf) -> PathBuf {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !self.vault.found_in_text(&name) {
            return path;
        }
        // A kind of file stays told where it gives nothing away.
        let kind = path
            .extension()
            .map(|kind| format!(".{}", kind.to_string_lossy()))
            .filter(|kind| {
                kind.len() <= 9
                    && kind[1..].chars().all(|c| c.is_ascii_alphanumeric())
                    && !self.vault.found_in_text(kind)
            })
            .unwrap_or_default();
        let named = |n: usize| path.with_file_name(format!("redacted-{n}{kind}"));
        let free = (1..).find(|n| !named(*n).exists()).unwrap_or_default();
        let plain = named(free);
        match std::fs::rename(&path, &plain) {
            Ok(()) => plain,
            Err(_) => path,
        }
    }

    /// A file kept in the run's `downloads`, as an artifact.
    fn kept_file(
        &self,
        path: &std::path::Path,
        bytes: &[u8],
        url: Option<String>,
        name: Option<String>,
    ) -> Artifact {
        let rel = self
            .downloads
            .parent()
            .and_then(|tree| path.strip_prefix(tree).ok())
            .unwrap_or(path);
        Artifact::new(
            ArtifactKind::Download,
            path.to_owned(),
            rel.to_string_lossy().into_owned(),
            crate::input::sha256(bytes),
            bytes.len() as u64,
        )
        .with_download(webprobe_report::DownloadMeta::new(url, name))
    }

    /// `popup "name"`: the triggers run on the opener, the page they
    /// opened binds where the block's own `page "name"` stands and runs
    /// it, and the popup closes at the block's end whatever happens.
    fn popup(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Popup { name, children, .. } = step else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        if let Some(flow) = self.ensure_open(step)? {
            return Ok(flow);
        }
        if let Err(error) = self.driver.arm_popup() {
            return self.failed(error, &info, detail, started);
        }
        let opener = self.landed.clone();
        let walked = self.popup_body(name, children, &info, detail, started);
        let closed = self.driver.close_popup();
        self.landed = opener;
        match (walked, closed) {
            (Ok(flow), Ok(())) => Ok(flow),
            (Ok(_), Err(error)) => Err(backend_failure(error)),
            (Err(failure), _) => Err(failure),
        }
    }

    /// The popup block's body: trigger steps on the opener until the
    /// first `page`, the bind, then the rest in order.
    fn popup_body(
        &mut self,
        name: &str,
        children: &[Step],
        info: &Info,
        detail: Detail,
        started: Instant,
    ) -> Result<Flow, Failure> {
        let split = children
            .iter()
            .position(|child| matches!(child, Step::Page { .. }))
            .unwrap_or(children.len());
        let (triggers, rest) = children.split_at(split);
        let flow = self.triggers(info, triggers)?;
        if !matches!(flow, Flow::Next) {
            for child in rest {
                self.not_run_cause(child, NotRunCause::AbortedPage);
            }
            return Ok(flow);
        }
        let timeout = self.step_bound(info);
        match self.driver.bind_popup(name, timeout) {
            Ok(url) => {
                self.landed = Some(url.clone());
                let mut detail = detail;
                detail.observed = Some(format!("popup {name} at {url}"));
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
            }
            Err(error) => {
                let flow = self.failed(error, info, detail, started)?;
                if !matches!(flow, Flow::Next) {
                    for child in rest {
                        self.not_run_cause(child, NotRunCause::AbortedPage);
                    }
                }
                return Ok(flow);
            }
        }
        let mut aborted = None;
        for child in rest {
            if aborted.is_some() {
                self.not_run_cause(child, NotRunCause::AbortedPage);
                continue;
            }
            self.interrupted()?;
            self.fire_guards()?;
            let flow = match child {
                Step::Page { children, .. } => {
                    let entered = self.driver.open_named_page(Some(name));
                    match entered {
                        Ok(_) => {
                            let flow = self
                                .sequence(children)
                                .and_then(|flow| self.fire_guards().map(|()| flow));
                            let back = self.driver.resume_opener();
                            let flow = flow?;
                            back.map_err(backend_failure)?;
                            flow
                        }
                        Err(error) => {
                            let child_info = self::info(child);
                            let detail = self.detail(&child_info);
                            self.failed(error, &child_info, detail, Instant::now())?
                        }
                    }
                }
                other => self.one(other)?,
            };
            match flow {
                Flow::Next => {}
                Flow::Abort(Abort::Miss) => return Ok(Flow::Abort(Abort::Miss)),
                reason => aborted = Some(reason),
            }
        }
        Ok(aborted.unwrap_or(Flow::Next))
    }

    /// `screenshot`: capture one scope, mask what the document masks,
    /// gate the PNG the browser answered, and persist it under the run's
    /// `shots/`. A gate or write failure is a persistence failure: the
    /// run never claims a shot it cannot show.
    ///
    /// A page that goes to another document meanwhile takes with it what was
    /// held, measured and masked for the picture, and mostly the picture:
    /// all of it is done again where the page stands then.
    fn screenshot_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        const TRIES: usize = 4;
        for _ in 1..TRIES {
            if let Some(flow) = self.picture(step, false)? {
                return Ok(flow);
            }
            // The one it went to is pictured once it is loaded, or has had
            // long enough.
            let patience = self.step_bound(&info(step)).min(Duration::from_secs(5));
            let _ = self.driver.wait_load(LoadState::Load, patience);
            if let Some(flow) = self.keep_up(step)? {
                return Ok(flow);
            }
        }
        Ok(self.picture(step, true)?.unwrap_or(Flow::Next))
    }

    /// One try at a `screenshot`; nothing where the page went to another
    /// document under it, unless this is the `last`.
    fn picture(&mut self, step: &Step, last: bool) -> Result<Option<Flow>, Failure> {
        let freeze =
            matches!(step, Step::Screenshot { animations, .. } if animations == "disabled");
        let stood = self.driver.documents();
        if freeze && let Err(error) = self.driver.freeze(true) {
            // The page may have gone as it was held.
            let moved = self.driver.documents() != stood;
            if moved && !last {
                return Ok(None);
            }
            let error = if moved { went_on() } else { error };
            let info = info(step);
            let detail = self.detail(&info);
            return self.failed(error, &info, detail, Instant::now()).map(Some);
        }
        let flow = self.take_screenshot(step, stood, last);
        // Withdrawn on every way out, so that no failed capture leaves the
        // page frozen. A page that is gone has nothing to let go, nor a
        // layout to give back.
        let released = if freeze {
            self.driver.freeze(false)
        } else {
            Ok(())
        };
        let _ = self.driver.settle_window();
        let released = released.map_err(|error| self.driver.whose_silence(error));
        match released {
            // A document that is gone lets go itself, at `pagehide`.
            Err(error)
                if matches!(flow, Ok(Some(_)))
                    && self.driver.documents() == stood
                    && step_error(&error).is_none() =>
            {
                Err(backend_failure(error))
            }
            _ => flow,
        }
    }

    /// Where what a shot masks stands now, by locator.
    fn mask_boxes(
        &mut self,
        hidden: &[String],
        viewport_space: bool,
    ) -> Result<Vec<Vec<PageBox>>, PageError> {
        hidden
            .iter()
            .map(|locator| self.driver.read_page_box(locator, true, viewport_space))
            .collect()
    }

    /// Take the picture, and say what in it the masks cover. What has moved
    /// since it was asked for, once, as the browser laid the page out for
    /// the picture, or by a script, is not where either look found it: the
    /// picture is taken again. What never stands still is covered on all
    /// its way.
    fn masked_shot(
        &mut self,
        shot: &Shot,
        hidden: &[String],
        viewport_space: bool,
    ) -> Result<(Vec<u8>, Vec<PageBox>), PageError> {
        const LOOKS: usize = 4;
        let mut seen = vec![self.mask_boxes(hidden, viewport_space).unwrap_or_default()];
        loop {
            let captured = self.driver.screenshot(shot)?;
            if hidden.is_empty() {
                return Ok((captured, Vec::new()));
            }
            let now = self.mask_boxes(hidden, viewport_space)?;
            if seen.last() == Some(&now) {
                return Ok((captured, now.into_iter().flatten().collect()));
            }
            seen.push(now);
            if seen.len() > LOOKS {
                return Ok((captured, ways(&seen)));
            }
        }
    }

    /// Take the picture of the page's `stood`th document and record it;
    /// nothing where the page stands at another and this is not the `last`
    /// try.
    fn take_screenshot(
        &mut self,
        step: &Step,
        stood: u64,
        last: bool,
    ) -> Result<Option<Flow>, Failure> {
        let Step::Screenshot {
            scope,
            target,
            rect,
            mask,
            animations,
            ..
        } = step
        else {
            return Ok(Some(Flow::Next));
        };
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        let mut detail = detail;
        // Resolve the scope: a clip origin in page coordinates, the
        // space masks and rect children speak in.
        let (shot, origin, viewport_space) =
            match self.shot_of(scope, target, rect, &info, &mut detail, stood, last)? {
                ResolvedShot::Shot(shot, origin, viewport_space) => (shot, origin, viewport_space),
                ResolvedShot::Done(flow) => return Ok(Some(flow)),
                ResolvedShot::Moved => return Ok(None),
            };
        let mut origin = origin;
        let mut hidden = Vec::new();
        for locator in mask {
            match self.interp(locator) {
                Ok(resolved) => hidden.push(resolved),
                Err(why) => {
                    return self
                        .error_flow(detail, &info, Code::UnsetVariable, why)
                        .map(Some);
                }
            }
        }
        if let Shot::Rect(x, _, width, _) = shot
            && x < 0.0
            && (x + width <= 0.0 || self.driver.runs_left())
        {
            let why = "the area lies left of where the page starts, and the browser pictures \
                       nothing there; `scope=viewport` shows what the window does";
            return self
                .error_flow(detail, &info, Code::ScreenshotFailed, why.to_owned())
                .map(Some);
        }
        let (shot, mut left) = within_page(shot);
        let taken = self.masked_shot(&shot, &hidden, viewport_space);
        let (mut captured, mut rects) = match taken {
            Err(error) if self.driver.documents() == stood => {
                return self.failed(error, &info, detail, started).map(Some);
            }
            // Of a page that goes on and on no picture need come.
            Err(_) if last => {
                return self.failed(went_on(), &info, detail, started).map(Some);
            }
            Err(_) => return Ok(None),
            Ok(taken) => taken,
        };
        // An element past the window may have moved as the browser laid
        // the page out for the picture: then it is taken where it is now.
        if let Some(target) = target
            && let Ok(target) = self.interp(target)
            && let Ok(boxes) = self.driver.read_page_box(&target, false, false)
            && let Some(&(x, y, width, height)) = boxes.first()
            && let Shot::Rect(was_x, was_y, was_width, was_height) = shot
            && [
                (x, was_x - left),
                (y, was_y),
                (width, was_width + left),
                (height, was_height),
            ]
            .iter()
            .any(|(now, was)| (now - was).abs() >= 0.5)
            && let (moved, cut) = within_page(Shot::Rect(x, y, width, height))
            && let Ok(again) = self.masked_shot(&moved, &hidden, viewport_space)
        {
            (captured, rects) = again;
            left = cut;
            origin = Some((x, y));
        }
        if self.driver.documents() != stood {
            if !last {
                return Ok(None);
            }
            // What was held, measured or masked was of a document that is
            // gone.
            if animations == "disabled" || target.is_some() || !hidden.is_empty() {
                return self.failed(went_on(), &info, detail, started).map(Some);
            }
        }
        let mut image = webprobe_ext::pixels::decode_png(&captured).map_err(|_| {
            Failure::coded(
                Code::PersistenceFailed,
                "the browser's screenshot bytes are not a decodable png".to_owned(),
            )
        })?;
        let scale = self.driver.pixel_ratio();
        image = image.at_scale(scale);
        let missing = (left * scale).round() as u64;
        if missing + image.width > WIDEST_SHOT {
            let why = format!("the area is {} pixels wide", missing + image.width);
            return self
                .error_flow(detail, &info, Code::ScreenshotFailed, why)
                .map(Some);
        }
        if missing > 0 {
            image.pad_left(missing);
        }
        if !mask.is_empty() {
            for (x, y, width, height) in rects {
                let (x, y) = match origin {
                    Some((origin_x, origin_y)) => (x - origin_x, y - origin_y),
                    None => (x, y),
                };
                webprobe_ext::pixels::mask(&mut image, x, y, width, height);
            }
        }
        let bytes = if mask.is_empty() && missing == 0 {
            captured
        } else {
            webprobe_ext::pixels::encode(&image).map_err(|_| {
                Failure::coded(
                    Code::PersistenceFailed,
                    "the masked screenshot did not re-encode".to_owned(),
                )
            })?
        };
        // The validity gate: decode and non-zero dimensions, on every
        // written shot, masked or not.
        let (width, height) = webprobe_ext::pixels::validate_png(&bytes).map_err(|_| {
            Failure::coded(
                Code::PersistenceFailed,
                "the shot failed the png validity gate".to_owned(),
            )
        })?;
        self.shot_seq += 1;
        let name = format!("shot-{:04}.png", self.shot_seq);
        let path = self.shots.join(&name);
        let rel = format!("shots/{name}");
        std::fs::create_dir_all(&self.shots).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", self.shots.display()),
            )
        })?;
        std::fs::write(&path, &bytes).map_err(|error| {
            Failure::coded(
                Code::PersistenceFailed,
                format!("{}: {error}", path.display()),
            )
        })?;
        if scale != 1.0 {
            self.shot_scales.insert(path.clone(), scale);
        }
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(&bytes);
        let sha256 = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        detail.observed = Some(format!(
            "{rel} ({width}x{height}){}",
            blank_in(self.driver.undrawn())
        ));
        if let Some(into) = info.capture.as_deref() {
            detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
            let source = info.secret.then_some(SecretSource::Capture);
            let shown = path.display().to_string();
            let value = Val::Scalar(Scalar::Str(shown));
            if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                detail.capture = None;
                return self.short_secret(detail, &info, started, why).map(Some);
            }
            self.bind(into, value, source);
        }
        detail.artifacts.push(
            Artifact::new(
                ArtifactKind::Screenshot,
                path,
                rel,
                sha256,
                bytes.len() as u64,
            )
            .with_media_type(Some("image/png".to_owned())),
        );
        detail.duration_ms = Some(elapsed_ms(started));
        let reporting = info.show != SchemaShow::None;
        if reporting {
            detail.show = Some(show_report(info.show));
        }
        let mut record = Record::new(Status::Ok, None).with_detail(detail);
        if reporting || !self.driver.undrawn().is_empty() {
            record = record.reporting();
        }
        self.record(record);
        Ok(Some(Flow::Next))
    }

    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)] // the step's scope, and the try it is read in
    fn shot_of(
        &mut self,
        scope: &Option<String>,
        target: &Option<String>,
        rect: &Option<(String, String, String, String)>,
        info: &Info,
        detail: &mut Detail,
        stood: u64,
        last: bool,
    ) -> Result<ResolvedShot, Failure> {
        if scope.as_deref() == Some("viewport") {
            return Ok(ResolvedShot::Shot(Shot::Viewport, None, true));
        }
        if scope.as_deref() == Some("full") {
            return Ok(ResolvedShot::Shot(Shot::Full, None, false));
        }
        if let Some(target) = target {
            let resolved = match self.interp(target) {
                Ok(resolved) => resolved,
                Err(why) => {
                    let moved = std::mem::take(detail);
                    return Ok(ResolvedShot::Done(self.error_flow(
                        moved,
                        info,
                        Code::UnsetVariable,
                        why,
                    )?));
                }
            };
            let read = self
                .driver
                .read_page_box(&resolved, false, false)
                .map(|boxes| boxes.first().copied());
            // What was measured, or not found, was of a document that is
            // gone: measured again where the page stands.
            if self.driver.documents() != stood {
                if !last {
                    return Ok(ResolvedShot::Moved);
                }
                let moved = std::mem::take(detail);
                let flow = self.failed(went_on(), info, moved, Instant::now())?;
                return Ok(ResolvedShot::Done(flow));
            }
            let (x, y, width, height) = match read {
                Ok(Some(boxed)) => boxed,
                Ok(None) => {
                    let moved = std::mem::take(detail);
                    return Ok(ResolvedShot::Done(self.error_flow(
                        moved,
                        info,
                        Code::LocatorZero,
                        format!("{resolved:?} matched no element"),
                    )?));
                }
                Err(error) => {
                    let moved = std::mem::take(detail);
                    let started = Instant::now();
                    return match self.failed(error, info, moved, started) {
                        Ok(flow) => Ok(ResolvedShot::Done(flow)),
                        Err(failure) => Err(failure),
                    };
                }
            };
            return Ok(ResolvedShot::Shot(
                Shot::Rect(x, y, width, height),
                Some((x, y)),
                false,
            ));
        }
        if let Some((x, y, width, height)) = rect {
            let resolved = (
                self.interp(x),
                self.interp(y),
                self.interp(width),
                self.interp(height),
            );
            let numbers = match resolved {
                (Ok(x), Ok(y), Ok(width), Ok(height)) => (
                    x.parse::<f64>(),
                    y.parse::<f64>(),
                    width.parse::<f64>(),
                    height.parse::<f64>(),
                ),
                (Err(why), ..) | (_, Err(why), ..) | (_, _, Err(why), _) | (_, _, _, Err(why)) => {
                    let moved = std::mem::take(detail);
                    return Ok(ResolvedShot::Done(self.error_flow(
                        moved,
                        info,
                        Code::UnsetVariable,
                        why,
                    )?));
                }
            };
            match numbers {
                (Ok(x), Ok(y), Ok(width), Ok(height)) => {
                    return Ok(ResolvedShot::Shot(
                        Shot::Rect(x, y, width, height),
                        Some((x, y)),
                        false,
                    ));
                }
                _ => {
                    let moved = std::mem::take(detail);
                    return Ok(ResolvedShot::Done(self.error_flow(
                        moved,
                        info,
                        Code::UnsetVariable,
                        "the rect is not four numbers".to_owned(),
                    )?));
                }
            }
        }
        Err(Failure::coded(
            Code::DriverUnavailable,
            "the screenshot named no scope the plan admits".to_owned(),
        ))
    }

    /// `pixels`: a host-side read over a captured shot. The image must
    /// decode — a shot that was never produced is an error, never a
    /// no-op.
    fn pixels_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Pixels {
            image,
            op,
            fg,
            bg,
            at,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let resolved = match self.interp(image) {
            Ok(resolved) => resolved,
            Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
        };
        let path = PathBuf::from(&resolved);
        let scale = self.shot_scales.get(&path).copied().unwrap_or(1.0);
        let answer = match op.as_str() {
            "sample" => {
                let Some(at) = at else {
                    return self.error_flow(
                        detail,
                        &info,
                        Code::PixelsOutOfRange,
                        "`sample` needs an `at=\"x,y\"` point".to_owned(),
                    );
                };
                let at = match self.interp(at) {
                    Ok(at) => at,
                    Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
                };
                webprobe_ext::pixels::decode(&path)
                    .and_then(|image| webprobe_ext::pixels::sample(&image.at_scale(scale), &at))
            }
            "contrast" => {
                let mut missing = |which: &str| {
                    self.error_flow(
                        std::mem::take(&mut detail),
                        &info,
                        Code::PixelsColorInvalid,
                        format!("`contrast` needs `{which}=`"),
                    )
                };
                let (Some(fg), Some(bg)) = (fg, bg) else {
                    return missing(if fg.is_none() { "fg" } else { "bg" });
                };
                let resolved = (self.interp(fg), self.interp(bg));
                let (fg, bg) = match resolved {
                    (Ok(fg), Ok(bg)) => (fg, bg),
                    (Err(why), _) | (_, Err(why)) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                };
                webprobe_ext::pixels::decode(&path)
                    .and_then(|_| webprobe_ext::pixels::contrast(&fg, &bg))
            }
            "luminance" => {
                // The colour `fg=` names, else the point or region `at=`
                // names, else the whole shot's mean.
                let (fg, at) = match (
                    fg.as_ref().map(|fg| self.interp(fg)).transpose(),
                    at.as_ref().map(|at| self.interp(at)).transpose(),
                ) {
                    (Ok(fg), Ok(at)) => (fg, at),
                    (Err(why), _) | (_, Err(why)) => {
                        return self.error_flow(detail, &info, Code::UnsetVariable, why);
                    }
                };
                webprobe_ext::pixels::decode(&path).and_then(|image| match fg {
                    Some(fg) => webprobe_ext::pixels::colour_luminance(&fg),
                    None => {
                        let image = image.at_scale(scale);
                        webprobe_ext::pixels::region_luminance(&image, at.as_deref())
                    }
                })
            }
            _ => webprobe_ext::pixels::decode(&path)
                .map(|image| webprobe_ext::pixels::dominant(&image)),
        };
        match answer {
            Ok(value) => {
                detail.observed = Some(value.clone());
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    let value = Val::Scalar(Scalar::Str(value));
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            Err(error) => {
                let (code, message) = match &error {
                    webprobe_ext::pixels::PixelsError::Unreadable(path, why) => {
                        (Code::PixelsUnreadable, format!("{path:?}: {why}"))
                    }
                    webprobe_ext::pixels::PixelsError::Invalid(path) => (
                        Code::PixelsUnreadable,
                        format!("{path:?} is not a decodable png"),
                    ),
                    webprobe_ext::pixels::PixelsError::Color(colour) => (
                        Code::PixelsColorInvalid,
                        format!("the colour {colour:?} does not parse"),
                    ),
                    webprobe_ext::pixels::PixelsError::OutOfRange(at, width, height) => (
                        Code::PixelsOutOfRange,
                        format!("{at:?} lies outside the {width}x{height} image"),
                    ),
                    _ => (Code::PixelsUnreadable, error.to_string()),
                };
                if info.optional {
                    return Ok(self.optional_miss(detail, code, message, started));
                }
                self.error_flow(detail, &info, code, message)
            }
        }
    }

    /// `eval`: page script with `${…}` interpolated like every other
    /// template surface, JSON-only answer, both bounds held. Every use
    /// — even one that never delivers — is a declared elision.
    fn eval_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Eval { script, reason, .. } = step else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let timeout = Duration::from_millis(
            info.timeout_ms
                .or(self.step_timeout_ms)
                .unwrap_or(EVAL_TIMEOUT_MAX_MS)
                .min(EVAL_TIMEOUT_MAX_MS),
        );
        let elision = || Elision::Eval {
            source: webprobe_report::EvalSource::Eval,
            reason: reason.clone(),
        };
        let error_with_elision = |interp: &mut Self,
                                  detail: Detail,
                                  info: &Info,
                                  code: Code,
                                  message: String|
         -> Result<Flow, Failure> {
            let mut detail = detail;
            detail.observed = Some(message);
            interp.record(
                Record::new(Status::Error, None)
                    .with_detail(detail)
                    .with_code(code)
                    .with_elision(elision()),
            );
            let _ = info;
            Ok(Flow::Abort(Abort::Error))
        };
        let script = match self.interp(script) {
            Ok(script) => script,
            Err(why) => {
                return error_with_elision(self, detail, &info, Code::UnsetVariable, why);
            }
        };
        match self.driver.eval_script(&script, timeout) {
            Err(error) => {
                let error = self.driver.whose_silence(error);
                match step_error(&error) {
                    Some((code, message)) => error_with_elision(self, detail, &info, code, message),
                    None => Err(backend_failure(error)),
                }
            }
            Ok(answer) => {
                if answer.len() > EVAL_RETURN_MAX_BYTES {
                    return error_with_elision(
                        self,
                        detail,
                        &info,
                        Code::EvalResultTooLarge,
                        format!(
                            "the eval answered {} bytes, past the {} KiB bound",
                            answer.len(),
                            EVAL_RETURN_MAX_BYTES / 1024
                        ),
                    );
                }
                let parsed = match serde_json::from_str::<serde_json::Value>(&answer) {
                    Ok(parsed) => parsed,
                    Err(why) => {
                        return error_with_elision(
                            self,
                            detail,
                            &info,
                            Code::EvalFailed,
                            format!("the eval answered no json: {why}"),
                        );
                    }
                };
                let value = json_value(&parsed);
                detail.observed = Some(value.render());
                self.conceal(&info, info.secret, &value, &mut detail);
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.settle_capture(
                        &info,
                        &mut detail,
                        into,
                        &capture::Form::Eval(&parsed),
                        &value,
                        save_of(step),
                    )?;
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None)
                    .with_detail(detail)
                    .with_elision(elision());
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
        }
    }

    /// `init-script` as a context option: installed on every page the
    /// context opens from here on. One elision, counted once.
    fn init_script_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::InitScript {
            script,
            file,
            reason,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let text = match (script, file) {
            (Some(script), _) => script.clone(),
            (None, Some(file)) => {
                let bytes = self.delivered(site_of(step), &info, file)?;
                String::from_utf8(bytes).map_err(|_| {
                    Failure::infra(format!(
                        "`{}` at line {}: the file vet read is not utf-8 script text",
                        info.name,
                        site_of(step).line
                    ))
                })?
            }
            _ => {
                return Err(Failure::infra(format!(
                    "`{}` at line {} names no script, and vet did not refuse it",
                    info.name,
                    site_of(step).line
                )));
            }
        };
        match self.driver.add_init_script(&text) {
            Ok(()) => {
                detail.observed = Some(format!("installed {} byte(s) of init script", text.len()));
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(
                    Record::new(Status::Ok, None)
                        .with_detail(detail)
                        .with_elision(Elision::Eval {
                            source: webprobe_report::EvalSource::InitScript,
                            reason: reason.clone(),
                        }),
                );
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// `stability arm`: open the jump observation window. The step
    /// only drops what the window held, so the stability reads that
    /// follow report jumps since here.
    fn stability_arm_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        match self.driver.stability_arm() {
            Ok(()) => {
                detail.observed = Some("the jump window opened".to_owned());
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// `axe`: resolve the pinned axe-core bundle through the node
    /// toolchain (once a run), inject it with the driver's own script,
    /// and bind one record per violated rule on each node.
    fn axe_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Axe {
            scope,
            tags,
            timeout_ms,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let Some(spawner) = self.external else {
            return Err(Failure::coded(
                Code::NodeToolchainUnavailable,
                "the audit step has no grant to run its toolchain under".to_owned(),
            ));
        };
        if self.axe_bundle.is_none() {
            let deadline = external::fetch_bound(*timeout_ms);
            let bundle = external::axe_bundle(spawner, deadline)?;
            self.axe_bundle = Some(bundle);
        }
        let bundle = self.axe_bundle.clone().unwrap_or_default();
        let scope = match scope.as_deref() {
            Some(scope) => match self.interp(scope) {
                Ok(scope) => Some(scope),
                Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
            },
            None => None,
        };
        let timeout = Duration::from_millis(
            timeout_ms
                .unwrap_or(DEFAULT_TIMEOUT_MS)
                .min(external::RUN_CEILING_MS),
        );
        match self
            .driver
            .run_axe(&bundle, scope.as_deref(), tags, timeout)
        {
            Ok(violations) => {
                let mut rules: Vec<&str> = violations.iter().map(|row| row.rule.as_str()).collect();
                rules.sort_unstable();
                rules.dedup();
                let observed = format!("{} violations, {}", violations.len(), rules.join(", "));
                let records = serde_json::json!({
                    "schemaVersion": webprobe_report::SCHEMA_VERSION,
                    "path": detail.path,
                    "scope": scope,
                    "tags": tags,
                    "violations": violations
                        .iter()
                        .map(|row| serde_json::json!({
                            "rule": row.rule,
                            "impact": row.impact,
                            "help": row.help,
                            "url": row.url,
                            "target": row.target,
                            "html": row.html,
                        }))
                        .collect::<Vec<_>>(),
                });
                let artifact = self.write_audit(&records)?;
                detail.artifacts.push(artifact);
                let value = Val::List(
                    violations
                        .into_iter()
                        .map(|row| {
                            Row::Record(vec![
                                ("rule".to_owned(), row.rule),
                                ("impact".to_owned(), row.impact),
                                ("help".to_owned(), row.help),
                                ("url".to_owned(), row.url),
                                ("target".to_owned(), row.target),
                                ("html".to_owned(), row.html),
                            ])
                        })
                        .collect(),
                );
                detail.observed = Some(observed);
                self.conceal(&info, info.secret, &value, &mut detail);
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    let source = info.secret.then_some(SecretSource::Capture);
                    if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                        detail.capture = None;
                        return self.short_secret(detail, &info, started, why);
                    }
                    self.bind(into, value, source);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// `lighthouse`: run the pinned Lighthouse against the url under
    /// the run's grant, its engine the run's own full-class browser.
    /// Each audited category binds one score record; a named threshold
    /// judges every one of them as a check.
    fn lighthouse_step(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Lighthouse {
            url,
            categories,
            threshold,
            timeout_ms,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let Some(spawner) = self.external else {
            return Err(Failure::coded(
                Code::NodeToolchainUnavailable,
                "the audit step has no grant to run its toolchain under".to_owned(),
            ));
        };
        let Some(browser) = self.browser.clone() else {
            return Err(Failure::coded(
                Code::NodeToolchainUnavailable,
                "the run resolved no browser binary for the audit to drive".to_owned(),
            ));
        };
        let target = match self.resolve_url(url) {
            Ok(url) => url,
            Err((code, why)) => return self.error_flow(detail, &info, code, why),
        };
        let deadline = external::run_bound(*timeout_ms);
        let report = external::lighthouse(spawner, &target, categories, &browser, deadline)?;
        let judged = report
            .get("categories")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                Failure::coded(
                    Code::NodePackageFailed,
                    format!(
                        "the {} report named no categories",
                        external::LIGHTHOUSE_SPEC
                    ),
                )
            })?;
        let audited: Vec<(String, Option<f64>)> = if categories.is_empty() {
            judged
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        value.get("score").and_then(serde_json::Value::as_f64),
                    )
                })
                .collect()
            // The report's own order is a serde_json map's insertion
            // order; the read answers sorted, so two runs of one page
            // agree row for row.
        } else {
            categories
                .iter()
                .map(|name| {
                    (
                        name.clone(),
                        judged
                            .get(name)
                            .and_then(|value| value.get("score"))
                            .and_then(serde_json::Value::as_f64),
                    )
                })
                .collect()
        };
        let mut audited = audited;
        audited.sort_by(|a, b| a.0.cmp(&b.0));
        let rows: Vec<Row> = audited
            .iter()
            .map(|(name, score)| {
                Row::Record(vec![
                    ("category".to_owned(), name.clone()),
                    (
                        "score".to_owned(),
                        score.map_or_else(
                            || "no score".to_owned(),
                            |score| number((score * 100.0).round()),
                        ),
                    ),
                ])
            })
            .collect();
        let observed = audited
            .iter()
            .map(|(name, score)| match score {
                Some(score) => format!("{name} {:.0}", score * 100.0),
                None => format!("{name} no score"),
            })
            .collect::<Vec<_>>()
            .join(" | ");
        let value = Val::List(rows);
        detail.observed = Some(observed);
        self.conceal(&info, info.secret, &value, &mut detail);
        if let Some(into) = info.capture.as_deref() {
            detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
            let source = info.secret.then_some(SecretSource::Capture);
            if let Some(why) = source.and_then(|_| below_floor(into, &value)) {
                detail.capture = None;
                return self.short_secret(detail, &info, started, why);
            }
            self.bind(into, value, source);
        }
        detail.duration_ms = Some(elapsed_ms(started));
        let reporting = info.show != SchemaShow::None;
        if reporting {
            detail.show = Some(show_report(info.show));
        }
        let mut record = Record::new(Status::Ok, None).with_detail(detail);
        if reporting {
            record = record.reporting();
        }
        self.record(record);
        // The threshold judges every audited category: each one is its
        // own check row, so a miss names the category and its score.
        if let Some(threshold) = threshold {
            for (name, score) in &audited {
                let mut row_info = info.clone();
                row_info.label = Some(name.clone());
                let mut row = self.detail(&row_info);
                let held = match score {
                    Some(score) => (score * 100.0).round() >= *threshold as f64,
                    None => false,
                };
                row.observed = Some(match score {
                    Some(score) => format!("{:.0}", score * 100.0),
                    None => "no score".to_owned(),
                });
                row.expected = Some(Expected::new("ge", threshold.to_string(), None));
                let status = if held { Status::Ok } else { Status::Fail };
                self.record(
                    Record::new(status, Some(Check::Expect))
                        .with_detail(row)
                        .with_duration(elapsed_ms(started)),
                );
            }
        }
        Ok(Flow::Next)
    }

    /// `set-cookie` and `clear-cookies`: jar operations wherever they
    /// stand in the context or a page of it.
    fn jar(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        let mut loaded = 0;
        let mut expired = 0;
        let attempted = match step {
            Step::SetCookie {
                name,
                value,
                url,
                domain,
                path,
                secure,
                http_only,
                same_site,
                ..
            } => {
                let resolved = match self.interp(value) {
                    Ok(value) => value,
                    Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
                };
                let url = match url {
                    Some(url) => match self.interp(url) {
                        Ok(url) => Some(url),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    None => None,
                };
                let name = match self.interp(name) {
                    Ok(name) => name,
                    Err(why) => return self.error_flow(detail, &info, Code::UnsetVariable, why),
                };
                self.driver.write_cookie(&webprobe_driver::CookieWrite {
                    name,
                    value: resolved,
                    url,
                    domain: domain.clone(),
                    path: path.clone(),
                    secure: *secure,
                    http_only: *http_only,
                    same_site: same_site.clone(),
                    expires: None,
                })
            }
            Step::ClearCookies { name, .. } => self.driver.clear_cookies(name.as_deref()),
            Step::LoadCookies { site, path, .. } => {
                let bytes = self.delivered(site, &info, path)?;
                let writes = jar::decode(&bytes).map_err(|why| {
                    Failure::infra(format!("the jar {path:?} read before the lease: {why}"))
                })?;
                let mut written = Ok(());
                for cookie in &writes {
                    written = self.driver.write_cookie(cookie);
                    if written.is_err() {
                        break;
                    }
                }
                // A browser keeps none of a cookie whose time has passed.
                let now = std::time::UNIX_EPOCH
                    .elapsed()
                    .map_or(0.0, |since| since.as_secs_f64());
                expired = writes
                    .iter()
                    .filter(|cookie| cookie.expires.is_some_and(|at| at > 0.0 && at <= now))
                    .count();
                loaded = writes.len() - expired;
                written
            }
            _ => return Ok(Flow::Next),
        };
        match attempted {
            Ok(()) => {
                let mut detail = detail;
                detail.observed = Some(match step {
                    Step::SetCookie { name, .. } => format!("set {name} in the jar"),
                    Step::LoadCookies { path, .. } => {
                        let past = match expired {
                            0 => String::new(),
                            n => format!("; {n} more had expired and are not in it"),
                        };
                        format!("loaded {loaded} cookie(s) from {path} into the jar{past}")
                    }
                    Step::ClearCookies {
                        name: Some(name), ..
                    } => format!("cleared {name} from the jar"),
                    _ => "cleared the jar".to_owned(),
                });
                detail.duration_ms = Some(elapsed_ms(started));
                let record = Record::new(Status::Ok, None).with_detail(detail);
                self.record(if expired > 0 {
                    record.reporting()
                } else {
                    record
                });
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// The context configuration steps: extra headers, routes, viewport
    /// and emulation, applied to the context and its current page.
    fn context_config(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let detail = self.detail(&info);
        let attempted = match step {
            Step::ExtraHeaders { headers, .. } => {
                let mut sent: Vec<(String, String)> = Vec::new();
                for (name, value) in headers {
                    match self.interp(value) {
                        Ok(value) => sent.push((name.clone(), value)),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    }
                }
                self.driver
                    .set_extra_headers(&sent)
                    .map(|()| format!("{} extra header(s)", sent.len()))
            }
            Step::Route {
                pattern,
                action,
                status,
                body_file,
                body: inline,
                content_type,
                method,
                ..
            } => {
                let resolved = match self.url_pattern(pattern, false) {
                    Ok(resolved) => resolved,
                    Err((code, why)) => return self.error_flow(detail, &info, code, why),
                };
                let body = match (body_file, inline) {
                    (Some(file), _) => self.delivered(site_of(step), &info, file)?,
                    (None, Some(text)) => match self.interp(text) {
                        Ok(text) => text.into_bytes(),
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    (None, None) => Vec::new(),
                };
                self.driver
                    .add_route(webprobe_driver::RouteRule {
                        pattern: resolved,
                        action: match action.as_str() {
                            "abort" => webprobe_kdl::types::RouteAction::Abort,
                            "continue" => webprobe_kdl::types::RouteAction::Continue,
                            _ => webprobe_kdl::types::RouteAction::Fulfill,
                        },
                        status: status.unwrap_or(200),
                        body,
                        content_type: content_type.clone(),
                        method: method.clone(),
                    })
                    .map(|()| {
                        format!(
                            "route {pattern} {}",
                            match action.as_str() {
                                "abort" => "aborts",
                                "continue" => "passes",
                                _ => "fulfills",
                            }
                        )
                    })
            }
            Step::Viewport {
                width, height, dpr, ..
            } => {
                let dimension = |spelled: &str| -> Result<u64, (Code, String)> {
                    let resolved = self
                        .interp(spelled)
                        .map_err(|why| (Code::UnsetVariable, why))?;
                    resolved.parse::<u64>().map_err(|_| {
                        (
                            Code::OperandInvalid,
                            format!("`viewport {resolved}` is not a whole number of pixels"),
                        )
                    })
                };
                let width = match dimension(width) {
                    Ok(width) => width,
                    Err((code, why)) => return self.error_flow(detail, &info, code, why),
                };
                let height = match dimension(height) {
                    Ok(height) => height,
                    Err((code, why)) => return self.error_flow(detail, &info, code, why),
                };
                self.driver
                    .set_viewport(width, height, dpr.clone())
                    .map(|()| format!("viewport {width}x{height}"))
            }
            Step::Emulate {
                color_scheme,
                reduced_motion,
                media,
                touch,
                javascript,
                locale,
                timezone,
                text_zoom,
                ..
            } => {
                let resolved = |spelled: &Option<String>| {
                    spelled.as_deref().map(|text| self.interp(text)).transpose()
                };
                let (color_scheme, reduced_motion, media, locale, timezone) = (
                    match resolved(color_scheme) {
                        Ok(resolved) => resolved,
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    match resolved(reduced_motion) {
                        Ok(resolved) => resolved,
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    match resolved(media) {
                        Ok(resolved) => resolved,
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    match resolved(locale) {
                        Ok(resolved) => resolved,
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                    match resolved(timezone) {
                        Ok(resolved) => resolved,
                        Err(why) => {
                            return self.error_flow(detail, &info, Code::UnsetVariable, why);
                        }
                    },
                );
                self.driver.emulate(
                    color_scheme.as_deref(),
                    reduced_motion.as_deref(),
                    media.as_deref(),
                    *touch,
                    *javascript,
                    locale.as_deref(),
                    timezone.as_deref(),
                    *text_zoom,
                )
            }
            _ => return Ok(Flow::Next),
        };
        match attempted {
            Ok(observed) => {
                let mut detail = detail;
                detail.observed = Some(observed);
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// One `in-frame` block: the children run against the frame's own
    /// document, entered before and left after on every way out.
    fn frame(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::InFrame {
            target, children, ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let target = match self.interp(target) {
            Ok(target) => target,
            Err(why) => {
                let info = info(step);
                let detail = self.detail(&info);
                return self.error_flow(detail, &info, Code::UnsetVariable, why);
            }
        };
        if let Some(flow) = self.ensure_open(step)? {
            return Ok(flow);
        }
        let info = info(step);
        let entered = self.driver.enter_frame(&target, self.step_bound(&info));
        let detail = self.detail(&info);
        match entered {
            Err(error) => self.failed(error, &info, detail, Instant::now()),
            Ok(()) => {
                let flow = self.sequence(children);
                // Leaving a frame never fails: the document nesting is
                // state, unwound whatever the children decided.
                let _ = self.driver.leave_frame();
                flow
            }
        }
    }

    /// The values steps: `let`, `const-from`, `read-file`, `glob` and
    /// `env`, each binding one name in the current scope.
    fn value(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let bound: Result<(String, Val, Option<SecretSource>), (Code, String)> = match step {
            Step::Let {
                name,
                value,
                secret,
                persist,
                default,
                ..
            } => match self.operand_or_default(value, default.as_ref()) {
                Ok(read) => {
                    let piece = self.names_secret(value)
                        || default
                            .as_ref()
                            .is_some_and(|value| self.names_secret(value));
                    self.mark_piece(name, piece);
                    let value = read;
                    if *persist {
                        // A `set` binds at the walk's top level, past any
                        // context frame, and is the one binding a
                        // session carries on.
                        let source = secret.then(|| SecretSource::Let);
                        if let Some(why) = source.and_then(|_| below_floor(name, &value)) {
                            return self.short_secret(detail, &info, started, why);
                        }
                        let rendered = value.render();
                        if let Some(source) = source {
                            self.vault.bind(name, source, &rendered);
                            self.secret_names.insert(name.clone());
                        }
                        if let Some(frame) = self.scopes.first_mut() {
                            frame.insert(name.clone(), value);
                        }
                        self.persisted.insert(name.clone());
                        detail.observed = Some(self.shown_bound(name, rendered));
                        detail.capture =
                            Some(Capture::new(name.clone(), info.name.clone(), *secret));
                        detail.duration_ms = Some(elapsed_ms(started));
                        self.record(Record::new(Status::Ok, None).with_detail(detail));
                        return Ok(Flow::Next);
                    }
                    Ok((name.clone(), value, secret.then(|| SecretSource::Let)))
                }
                Err(why) => Err((Code::UnsetVariable, why)),
            },
            Step::Env {
                name,
                into,
                optional,
                ..
            } => match std::env::var(name) {
                Ok(found) => Ok((
                    into.clone(),
                    Val::Scalar(Scalar::Str(found)),
                    Some(SecretSource::Env),
                )),
                Err(_) if *optional => {
                    // An optional env miss is a declared elision; the
                    // name stays unbound, so using it is an error.
                    detail.duration_ms = Some(elapsed_ms(started));
                    let record = Record::new(Status::Warn, None)
                        .with_detail(detail)
                        .with_code(Code::UnsetVariable)
                        .with_elision(Elision::OptionalMiss {
                            code: Code::UnsetVariable,
                        });
                    self.record(record);
                    return Ok(Flow::Next);
                }
                Err(_) => Err((
                    Code::UnsetVariable,
                    format!("`env {name}` names no variable in the run's environment"),
                )),
            },
            Step::ReadFile {
                site, path, into, ..
            }
            | Step::ConstFrom {
                site, path, into, ..
            }
            | Step::Glob {
                site,
                pattern: path,
                into,
                ..
            } => {
                let json_path = match step {
                    Step::ConstFrom { json_path, .. } => json_path.as_deref(),
                    _ => None,
                };
                // Read before the lease; vet refused any read that could
                // not be, so a miss here is the plan and the run
                // disagreeing, never a document error.
                let read =
                    self.interp(path)
                        .ok()
                        .and_then(|path| match json_path {
                            Some(written) => self.interp(written).ok().map(|selected| {
                                webprobe_vet::host::read_key(&path, Some(&selected))
                            }),
                            None => Some(path),
                        })
                        .and_then(|key| self.hosts.value(site, &key));
                match read {
                    Some(value) => Ok((into.clone(), host_value(value), None)),
                    None => {
                        return Err(Failure::infra(format!(
                            "`{}` at line {} was not read before the lease",
                            info.name, site.line
                        )));
                    }
                }
            }
            _ => return Ok(Flow::Next),
        };
        // Every env read is redacted, but only one marked secret is
        // held to the floor: an unmarked read may be any length.
        let floored = match step {
            Step::Env { secret, .. } => *secret,
            _ => true,
        };
        match bound {
            Ok((name, value, source)) => {
                if let Some(why) = source
                    .filter(|_| floored)
                    .and_then(|_| below_floor(&name, &value))
                {
                    return self.short_secret(detail, &info, started, why);
                }
                let rendered = value.render();
                detail.observed = Some(self.shown_bound(&name, rendered));
                detail.capture = Some(Capture::new(
                    name.clone(),
                    info.name.clone(),
                    source.is_some(),
                ));
                detail.duration_ms = Some(elapsed_ms(started));
                self.bind(&name, value, source);
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            Err((code, why)) => self.error_flow(detail, &info, code, why),
        }
    }

    /// `print`: a reporting step whose observation is the interpolated
    /// template.
    fn print(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let Step::Print { value, .. } = step else {
            return Ok(Flow::Next);
        };
        let info = info(step);
        let mut detail = self.detail(&info);
        match self.interp(value) {
            Ok(rendered) => {
                detail.observed = Some(rendered);
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(
                    Record::new(Status::Ok, None)
                        .with_detail(detail)
                        .reporting(),
                );
                Ok(Flow::Next)
            }
            Err(why) => self.error_flow(detail, &info, Code::UnsetVariable, why),
        }
    }

    /// `if`/`else`: one comparison, one branch run, the other's steps
    /// recorded `not-run` in an untaken branch.
    fn conditional(
        &mut self,
        site: &Site,
        when: &Cond,
        then: &[Step],
        otherwise: &[Step],
    ) -> Result<Flow, Failure> {
        let held = self.judge(when);
        match held {
            Err((code, why)) => {
                let info = self.cond_info(site, when, "if");
                let detail = self.detail(&info);
                self.error_flow(detail, &info, code, why)
            }
            Ok(held) => {
                let (taken, untaken) = if held {
                    (then, otherwise)
                } else {
                    (otherwise, then)
                };
                let branch = if held { "if" } else { "else" };
                let label = when
                    .label
                    .as_deref()
                    .map_or_else(String::new, |label| format!(" {label}"));
                self.flow_note(format!(
                    "branch taken: {branch}{label} (line {})",
                    site.line
                ));
                self.branch_not_run(untaken);
                self.sequence(taken)
            }
        }
    }

    /// The record identity of one `if` or `until` comparison.
    fn cond_info(&self, site: &Site, cond: &Cond, name: &str) -> Info {
        Info {
            site: site.clone(),
            name: name.to_owned(),
            label: cond.label.clone(),
            optional: false,
            timeout_ms: None,
            capture: None,
            secret: false,
            show: SchemaShow::None,
        }
    }

    /// Record every check of the branch not taken.
    fn branch_not_run(&mut self, steps: &[Step]) {
        for step in steps {
            if let Step::If {
                then, otherwise, ..
            } = step
            {
                self.branch_not_run(then);
                self.branch_not_run(otherwise);
                continue;
            } else if is_container(step) {
                if let Some(children) = children_of(step) {
                    self.branch_not_run(children);
                }
            } else {
                self.not_run_cause(step, NotRunCause::Branch);
            }
        }
    }

    /// `each`: a bounded walk over a captured list.
    fn each(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Each {
            list,
            item,
            index,
            limit,
            elide,
            children,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let info = info(step);
        // A path into a read (`${m.json.icons}`) names its structured
        // value, as `expect-fields` reads one.
        let rows = match self.record_operand(list) {
            Ok(Val::List(rows)) => rows,
            // An object iterates as its entries, in key order: each a
            // record of `key` and `value` (a nested value is its text).
            Ok(Val::Namespace(fields)) => fields
                .into_iter()
                .map(|(key, value)| {
                    Row::Record(vec![
                        ("key".to_owned(), key),
                        ("value".to_owned(), value.render()),
                    ])
                })
                .collect(),
            Ok(_) => {
                let detail = self.detail(&info);
                return self.error_flow(
                    detail,
                    &info,
                    Code::OperandInvalid,
                    "`each` iterates a captured list".to_owned(),
                );
            }
            Err(why) => {
                let detail = self.detail(&info);
                return self.error_flow(detail, &info, Code::UnsetVariable, why);
            }
        };
        let total = rows.len();
        if total == 0 {
            let mut detail = self.detail(&info);
            detail.observed = Some("the list is empty: nothing in the block ran".to_owned());
            self.record(
                Record::new(Status::Ok, None)
                    .with_detail(detail)
                    .reporting(),
            );
        }
        let limit = usize::try_from(*limit).unwrap_or(usize::MAX);
        let mut taken = total;
        if total > limit {
            if !*elide {
                let started = Instant::now();
                let mut detail = self.detail(&info);
                detail.observed = Some(total.to_string());
                detail.expected = Some(Expected::new("at-most", format!("limit={limit}"), None));
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(
                    Record::new(Status::Fail, Some(Check::EachOverflow))
                        .with_detail(detail)
                        .with_duration(elapsed_ms(started)),
                );
                return Ok(Flow::Next);
            }
            self.report.declare(Limitation::EachTruncated {
                items: u64::try_from(total - limit).unwrap_or(u64::MAX),
            });
            taken = limit;
        }
        let mut flow = Flow::Next;
        let appending = self.open_appends(children);
        self.scopes.push(BTreeMap::new());
        // An item of a secret list is as secret as the list.
        let marked = self.names_secret(list) && self.pieces.insert(item.clone());
        for (at, row) in rows.into_iter().take(taken).enumerate() {
            self.bind_loop(item, index, at, Val::Row(row));
            self.flow_note(format!(
                "loop each[{at}] of {taken} (line {})",
                info.site.line
            ));
            self.groups.push(format!("each[{at}]"));
            let one = self.sequence(children);
            self.groups.pop();
            match one {
                Ok(Flow::Next) => {}
                Ok(Flow::Abort(why)) => {
                    flow = Flow::Abort(why);
                    break;
                }
                Err(failure) => {
                    self.scopes.pop();
                    if marked {
                        self.pieces.remove(item);
                    }
                    self.drop_appends(&appending);
                    return Err(failure);
                }
            }
        }
        self.scopes.pop();
        if marked {
            self.pieces.remove(item);
        }
        self.settle_appends(&appending, &flow)?;
        Ok(flow)
    }

    /// `repeat`, optionally closing with `until`: the loop's bound is
    /// the count, and an `until` that never holds inside it exhausts
    /// the bound.
    fn repeat(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Repeat {
            times,
            index,
            until,
            children,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let mut flow = Flow::Next;
        let mut held = until.is_none();
        let mut last = String::new();
        let appending = self.open_appends(children);
        self.scopes.push(BTreeMap::new());
        for at in 0..*times {
            if let Some(frame) = self.scopes.last_mut() {
                frame.clear();
            }
            if let Some(index) = index {
                self.bind(index, Val::Scalar(Scalar::Str(at.to_string())), None);
            }
            self.flow_note(format!(
                "loop repeat[{at}] of {times} (line {})",
                site_of(step).line
            ));
            self.groups.push(format!("repeat[{at}]"));
            let one = self.sequence(children);
            self.groups.pop();
            match one {
                Ok(Flow::Next) => {}
                Ok(Flow::Abort(why)) => {
                    flow = Flow::Abort(why);
                    break;
                }
                Err(failure) => {
                    self.scopes.pop();
                    self.drop_appends(&appending);
                    return Err(failure);
                }
            }
            if let Some(until) = until {
                let started = Instant::now();
                let row_info = self.cond_info(&until.site, until, "until");
                match self.judge(until) {
                    Err((code, why)) => {
                        let detail = self.detail(&row_info);
                        flow = self.error_flow(detail, &row_info, code, why)?;
                        break;
                    }
                    Ok(true) => {
                        held = true;
                        let detail = self.detail(&row_info);
                        self.record(
                            Record::new(Status::Ok, Some(Check::RepeatUntil))
                                .with_detail(detail)
                                .with_duration(elapsed_ms(started)),
                        );
                        break;
                    }
                    Ok(false) => last = self.last_judged(until),
                }
            }
        }
        if let Some(until) = until
            && !held
            && matches!(flow, Flow::Next)
        {
            let row_info = self.cond_info(&until.site, until, "until");
            let detail = self.detail(&row_info);
            flow = self.error_flow(
                detail,
                &row_info,
                Code::BoundExhausted,
                format!("`until` never held within the repeat bound of {times}{last}"),
            )?;
        }
        let frame = self.scopes.pop().unwrap_or_default();
        // The pass an `until` held after is the loop's result: its
        // bindings, but the index, outlive the loop.
        if until.is_some() && held {
            self.escape(frame, index.as_deref());
        }
        self.settle_appends(&appending, &flow)?;
        Ok(flow)
    }

    /// `matrix`: every cell of the static fan-out runs unless `--bail`
    /// has stopped the walk; a FAIL or an error ends only its own cell.
    fn matrix(&mut self, step: &Step) -> Result<Flow, Failure> {
        let Step::Matrix {
            axes,
            children,
            label,
            ..
        } = step
        else {
            return Ok(Flow::Next);
        };
        let mut prefix = String::new();
        if let Some(label) = label {
            prefix = format!("{label}/");
        }
        let mut bailed = false;
        let axes = self.axis_values(step, axes)?;
        for coords in cells(&axes) {
            if bailed {
                self.report
                    .add_cell(Cell::new(coords).skipped(SkipReason::Bail));
                continue;
            }
            let index = self.report.add_cell(Cell::new(coords.clone()));
            // As the summary names it, so a repeated cell's steps are its own.
            let id = self.report.cells()[index].id();
            self.cell = Some(index);
            self.scopes.push(BTreeMap::new());
            for (name, value) in &coords {
                self.bind(name, Val::Scalar(Scalar::Str(value.clone())), None);
            }
            let group = format!("{prefix}{}", id.trim_start_matches("matrix"));
            self.flow_note(format!("cell {group}"));
            self.groups.push(group);
            let flow = self.sequence(children);
            self.groups.pop();
            self.scopes.pop();
            self.cell = None;
            flow?;
            if self.bail && self.cell_failed(index) {
                bailed = true;
            }
        }
        Ok(Flow::Next)
    }

    /// A matrix's axes with the values of each `from=` axis filled in.
    /// Vet read the file before the lease, counted the cells and kept the
    /// read; the name this resolves is that read's own binding, so the
    /// run fans out the cells vet counted. A miss is the plan and the
    /// run disagreeing, never a document error.
    fn axis_values(&self, step: &Step, axes: &[Axis]) -> Result<Vec<Axis>, Failure> {
        let site = site_of(step);
        let mut resolved = Vec::with_capacity(axes.len());
        for axis in axes {
            let mut axis = axis.clone();
            if let Some(written) = &axis.from {
                let disagree = |why: String| {
                    Failure::infra(format!(
                        "`axis {}` at line {} reads {written:?}, which vet resolved before the \
                         lease: {why}",
                        axis.name, site.line
                    ))
                };
                let reference = next_reference(written, 0)
                    .ok_or_else(|| disagree("it is not a reference".to_owned()))?;
                let Val::List(rows) = self
                    .resolve(reference.name, reference.path)
                    .map_err(disagree)?
                else {
                    return Err(disagree("it is not a list".to_owned()));
                };
                axis.values = rows
                    .iter()
                    .map(|row| match row {
                        Row::Item(scalar) => Ok(scalar.render()),
                        Row::Record(_) => Err(disagree("a value is a record".to_owned())),
                    })
                    .collect::<Result<_, _>>()?;
            }
            resolved.push(axis);
        }
        Ok(resolved)
    }

    /// Whether any step of the cell at `index` failed or errored.
    fn cell_failed(&self, index: usize) -> bool {
        self.report.steps().iter().any(|step| {
            step.cell() == Some(index) && matches!(step.status(), Status::Fail | Status::Error)
        })
    }

    /// `include`: the fragment's body runs in its own scope, its
    /// `input` bindings seeded and its bindings exported under `as`.
    fn include(
        &mut self,
        site: &Site,
        fragment: &str,
        export: Option<&str>,
        inputs: &[(String, KdlValue)],
        children: &[Step],
    ) -> Result<Flow, Failure> {
        let info = Info {
            site: site.clone(),
            name: "include".to_owned(),
            label: None,
            optional: false,
            timeout_ms: None,
            capture: None,
            secret: false,
            show: SchemaShow::None,
        };
        // Input names only: a value may be a secret, and the names
        // already say which bindings the fragment opens with.
        let names: Vec<&str> = inputs.iter().map(|(name, _)| name.as_str()).collect();
        let export_word = export.map_or_else(String::new, |name| format!(" as={name}"));
        let inputs_word = if names.is_empty() {
            String::new()
        } else {
            format!(" inputs={}", names.join(","))
        };
        self.flow_note(format!(
            "include enter: {fragment}{export_word}{inputs_word} (line {})",
            site.line
        ));
        self.scopes.push(BTreeMap::new());
        // A fragment is a scope of its own: the accumulations of the
        // caller are not its, and a name it accumulates is its own.
        let caller_appends = std::mem::take(&mut self.appends);
        let caller_secrets = self.secret_names.clone();
        let caller_pieces = self.pieces.clone();
        let mut seeded = true;
        for (name, value) in inputs {
            match self.operand(value) {
                Ok(read) => {
                    let piece = self.names_secret(value);
                    self.mark_piece(name, piece);
                    self.bind(name, read, None);
                }
                Err(why) => {
                    let detail = self.detail(&info);
                    if let Err(failure) = self.error_flow(detail, &info, Code::UnsetVariable, why) {
                        self.scopes.pop();
                        self.appends = caller_appends;
                        self.flow_note(format!("include exit: {fragment} (line {})", site.line));
                        return Err(failure);
                    }
                    seeded = false;
                    break;
                }
            }
        }
        let flow = if seeded {
            // A line inside a fragment counts in the fragment's document:
            // the path names it.
            self.groups.push(fragment.to_owned());
            let flow = self.sequence(children);
            self.groups.pop();
            flow
        } else {
            Ok(Flow::Abort(Abort::Error))
        };
        let frame = self.scopes.pop().unwrap_or_default();
        self.appends = caller_appends;
        // The fragment's names end with it, but one a `set` bound.
        let exported: Vec<String> = frame
            .keys()
            .filter(|name| self.secret_names.contains(*name))
            .chain(self.pieces.iter().filter(|piece| {
                // A piece may be an export of a fragment included there.
                let name = piece
                    .split_once('.')
                    .map_or(piece.as_str(), |(name, _)| name);
                frame.contains_key(name)
            }))
            .cloned()
            .collect();
        self.secret_names
            .retain(|name| caller_secrets.contains(name) || self.persisted.contains(name));
        self.pieces.retain(|name| self.persisted.contains(name));
        self.pieces.extend(caller_pieces);
        if let Some(export) = export {
            self.pieces
                .extend(exported.iter().map(|name| format!("{export}.{name}")));
            self.bind(export, Val::Namespace(frame), None);
        }
        self.flow_note(format!("include exit: {fragment} (line {})", site.line));
        flow
    }

    /// The checks: one record per judgement, each with its operands.
    fn check(&mut self, step: &Step) -> Result<Flow, Failure> {
        let info = info(step);
        match step {
            Step::Expect {
                actual,
                op,
                expected,
                tol,
                ..
            } => {
                let started = Instant::now();
                let mut detail = self.detail(&info);
                let held = self
                    .operands(actual, expected)
                    .map_err(|why| (Code::UnsetVariable, why))
                    .and_then(|(left, right)| {
                        let held = self.compared(
                            (actual, &left),
                            *op,
                            (expected, &right),
                            tol.as_deref(),
                        )?;
                        if !held {
                            // `count-eq` judges the length, so that is
                            // what it saw.
                            let seen = match (&left, op) {
                                (Val::List(rows), Op::CountEq) => rows.len().to_string(),
                                _ => left.render(),
                            };
                            detail.observed = Some(self.shown(&[actual], seen));
                        }
                        detail.expected = Some(Expected::new(
                            op_spelling(*op),
                            self.shown(&[expected], right.render()),
                            tol.clone(),
                        ));
                        Ok(held)
                    });
                self.check_record(&info, detail, started, Check::Expect, held)
            }
            Step::ExpectAllMatches {
                text,
                pattern,
                op,
                expected,
                tol,
                group,
                allow_empty,
                ..
            } => {
                let started = Instant::now();
                let mut detail = self.detail(&info);
                let judged = self.all_matches(text, pattern, *op, expected, tol.as_deref(), *group);
                match judged {
                    Err((code, why)) => self.error_flow(detail, &info, code, why),
                    Ok(found) => {
                        let held = match &found.violating {
                            Some(_) => false,
                            None => found.total > 0 || *allow_empty,
                        };
                        detail.observed = match (&found.violating, found.total) {
                            (Some((value, at)), total) => {
                                let value = self.shown(&[text], value.clone());
                                Some(format!("{value} (match {} of {total})", at + 1))
                            }
                            (None, 0) if !*allow_empty => {
                                Some("no match of the pattern in the text".to_owned())
                            }
                            _ => None,
                        };
                        if let Ok(Val::Scalar(want)) = self.operand(expected) {
                            detail.expected = Some(Expected::new(
                                op_spelling(*op),
                                self.shown(&[expected], want.render()),
                                tol.as_deref().map(str::to_owned),
                            ));
                        }
                        let status = if held { Status::Ok } else { Status::Fail };
                        self.record(
                            Record::new(status, Some(Check::Expect))
                                .with_detail(detail)
                                .with_duration(elapsed_ms(started)),
                        );
                        Ok(Flow::Next)
                    }
                }
            }
            Step::ExpectFields { actual, rows, .. } => {
                let records = match self.record_operand(actual) {
                    Ok(Val::List(rows)) => rows,
                    Ok(Val::Row(row @ Row::Record(_))) => vec![row],
                    Ok(Val::Namespace(fields)) => vec![namespace_record(&fields)],
                    Ok(_) => {
                        return self.error_flow(
                            self.detail(&info),
                            &info,
                            Code::OperandInvalid,
                            "the actual operand of `expect-fields` is neither a record nor a \
                             list of records"
                                .to_owned(),
                        );
                    }
                    Err(why) => {
                        return self.error_flow(
                            self.detail(&info),
                            &info,
                            Code::UnsetVariable,
                            why,
                        );
                    }
                };
                for row in rows {
                    let started = Instant::now();
                    let mut row_info = info.clone();
                    row_info.label = Some(match &info.label {
                        Some(label) => format!("{label}: {}", row.name),
                        None => row.name.clone(),
                    });
                    // The row holds when every item's field satisfies
                    // it; the first violating value is what shows.
                    let judged = (|| -> Result<Option<String>, (Code, String)> {
                        let expected = self.scalar_operand(&row.expected)?;
                        let mut violating = records.is_empty().then(|| NO_ITEMS.to_owned());
                        for captured in &records {
                            let value = captured.field(&row.name).ok_or_else(|| {
                                (
                                    Code::OperandInvalid,
                                    format!(
                                        "one record has no `{}` field this row judges",
                                        row.name
                                    ),
                                )
                            })?;
                            let held = compare(
                                &Scalar::Str(value.to_owned()),
                                row.op,
                                &expected,
                                row.tol.as_deref(),
                            );
                            if !held.unwrap_or(false) {
                                violating = Some(value.to_owned());
                                break;
                            }
                        }
                        Ok(violating)
                    })();
                    let detail = self.detail(&row_info);
                    match judged {
                        Err((code, why)) => {
                            return self.error_flow(detail, &row_info, code, why);
                        }
                        Ok(violating) => {
                            let status = if violating.is_none() {
                                Status::Ok
                            } else {
                                Status::Fail
                            };
                            let mut detail = detail;
                            detail.observed = violating.map(|value| self.shown(&[actual], value));
                            if !records.is_empty()
                                && let Ok(expected) = self.scalar(&row.expected)
                            {
                                detail.expected = Some(Expected::new(
                                    op_spelling(row.op),
                                    self.shown(&[&row.expected], expected.render()),
                                    row.tol.as_deref().map(str::to_owned),
                                ));
                            }
                            self.record(
                                Record::new(status, Some(Check::ExpectFieldsRow))
                                    .with_detail(detail)
                                    .with_duration(elapsed_ms(started)),
                            );
                        }
                    }
                }
                Ok(Flow::Next)
            }
            Step::ExpectOrdered {
                list,
                asc,
                strict,
                key,
                ..
            } => {
                let started = Instant::now();
                let mut detail = self.detail(&info);
                let held = match self.operand(list) {
                    Err(why) => Err((Code::UnsetVariable, why)),
                    Ok(Val::List(rows)) => {
                        let items: Result<Vec<String>, String> = rows
                            .iter()
                            .map(|row| match key.as_deref() {
                                Some(key) => row.field(key).map(str::to_owned).ok_or_else(|| {
                                    format!("one record has no `{key}` field to order by")
                                }),
                                None => Ok(row.render()),
                            })
                            .collect();
                        hollow(&rows, "expect-ordered")
                            .and(items.map_err(|why| (Code::OperandInvalid, why)))
                            .map(|items| {
                                if items.is_empty() {
                                    detail.observed = Some(NO_ITEMS.to_owned());
                                    return false;
                                }
                                let broken = disorder(&items, *asc, *strict);
                                if let Some(at) = broken {
                                    detail.observed = Some(format!(
                                        "{} before {} (items {} and {} of {})",
                                        self.shown(&[list], items[at].clone()),
                                        self.shown(&[list], items[at + 1].clone()),
                                        at + 1,
                                        at + 2,
                                        items.len()
                                    ));
                                }
                                broken.is_none()
                            })
                    }
                    Ok(_) => Err((
                        Code::OperandInvalid,
                        "the list operand of `expect-ordered` is not a list".to_owned(),
                    )),
                };
                match held {
                    Err((code, why)) => self.error_flow(detail, &info, code, why),
                    Ok(held) => {
                        let status = if held { Status::Ok } else { Status::Fail };
                        self.record(
                            Record::new(status, Some(Check::ExpectOrdered))
                                .with_detail(detail)
                                .with_duration(elapsed_ms(started)),
                        );
                        Ok(Flow::Next)
                    }
                }
            }
            Step::ExpectSameSet {
                actual, expected, ..
            } => {
                let started = Instant::now();
                let mut detail = self.detail(&info);
                let sets = (self.operand(actual), self.operand(expected));
                let held = match sets {
                    (Ok(Val::List(left)), Ok(Val::List(right)))
                        if hollow(&left, "expect-same-set").is_err()
                            || hollow(&right, "expect-same-set").is_err() =>
                    {
                        hollow(&left, "expect-same-set")
                            .and(hollow(&right, "expect-same-set"))
                            .map(|()| false)
                    }
                    (Ok(Val::List(left)), Ok(Val::List(right))) => {
                        let left: Vec<String> = left.iter().map(Row::render).collect();
                        let right: Vec<String> = right.iter().map(Row::render).collect();
                        let (extra, missing) = (unmatched(&left, &right), unmatched(&right, &left));
                        let held = extra.is_empty() && missing.is_empty();
                        if !held {
                            let of = |operand: &KdlValue, items: &[&String]| match items {
                                [] => "nothing".to_owned(),
                                items => {
                                    let items: Vec<String> = items
                                        .iter()
                                        .map(|item| self.shown(&[operand], (*item).clone()))
                                        .collect();
                                    self.shown(&[], items.join(", "))
                                }
                            };
                            detail.observed = Some(format!(
                                "only in the first: {}; only in the second: {}",
                                of(actual, &extra),
                                of(expected, &missing)
                            ));
                        }
                        Ok(held)
                    }
                    (Err(why), _) | (_, Err(why)) => Err((Code::UnsetVariable, why)),
                    _ => Err((
                        Code::OperandInvalid,
                        "`expect-same-set` compares two captured lists".to_owned(),
                    )),
                };
                match held {
                    Err((code, why)) => self.error_flow(detail, &info, code, why),
                    Ok(held) => {
                        let status = if held { Status::Ok } else { Status::Fail };
                        self.record(
                            Record::new(status, Some(Check::ExpectSameSet))
                                .with_detail(detail)
                                .with_duration(elapsed_ms(started)),
                        );
                        Ok(Flow::Next)
                    }
                }
            }
            _ => Ok(Flow::Next),
        }
    }

    /// The matches of `pattern` in `text` judged one by one against
    /// `op expected`, on the whole match or on capture `group` of it:
    /// how many there were, and the first that fails. A match whose
    /// group took no part in it has no value, so it fails.
    fn all_matches(
        &self,
        text: &KdlValue,
        pattern: &KdlValue,
        op: Op,
        expected: &KdlValue,
        tol: Option<&str>,
        group: Option<u64>,
    ) -> Result<Matches, (Code, String)> {
        let scalar = |value: &KdlValue, what: &str| match self.operand(value) {
            Ok(Val::Scalar(scalar)) => Ok(scalar),
            Ok(_) => Err((
                Code::ListCompareMode,
                format!("`expect-all-matches` takes one scalar {what}"),
            )),
            Err(why) => Err((Code::UnsetVariable, why)),
        };
        let text = scalar(text, "text")?.render();
        let (pattern_operand, expected_operand) = (pattern, expected);
        let pattern = scalar(pattern, "pattern")?.render();
        let expected = scalar(expected, "expected operand")?;
        let regex = regex::Regex::new(&pattern)
            .map_err(|error| (Code::PatternInvalid, pattern_failure(&pattern, &error)))
            .map_err(|error| self.told(pattern_operand, error))?;
        let group = group.unwrap_or(0) as usize;
        if group >= regex.captures_len() {
            let why = format!("the pattern {pattern:?} has no capture group {group}");
            return Err(self.told(pattern_operand, (Code::PatternInvalid, why)));
        }
        let mut total = 0;
        let mut violating = None;
        for captures in regex.captures_iter(&text) {
            let value = captures.get(group).map(|found| found.as_str());
            let held = match value {
                Some(value) => compare(&Scalar::Str(value.to_owned()), op, &expected, tol)
                    .map_err(|why| self.told(expected_operand, (comparison_code(&why), why)))?,
                None => false,
            };
            if !held && violating.is_none() {
                let shown =
                    value.map_or_else(|| format!("(group {group} took no part)"), str::to_owned);
                violating = Some((shown, total));
            }
            total += 1;
        }
        Ok(Matches { total, violating })
    }

    /// One check's record: ok or FAIL when it judged, an error when its
    /// operands would not resolve.
    fn check_record(
        &mut self,
        info: &Info,
        detail: Detail,
        started: Instant,
        check: Check,
        held: Result<bool, (Code, String)>,
    ) -> Result<Flow, Failure> {
        match held {
            Err((code, why)) => self.error_flow(detail, info, code, why),
            Ok(held) => {
                let status = if held { Status::Ok } else { Status::Fail };
                self.record(
                    Record::new(status, Some(check))
                        .with_detail(detail)
                        .with_duration(elapsed_ms(started)),
                );
                Ok(Flow::Next)
            }
        }
    }

    /// What a check's record shows of `text`, a value read from
    /// `operands`, redacted. A piece of a secret, a field of its record
    /// or an item of its list, is no form redaction knows: a text read
    /// through a secret name is withheld unless it is a form whole. The
    /// record keeps the text uncut, so a secret bound later is still
    /// found in it; the encodings cut it.
    fn shown(&self, operands: &[&KdlValue], text: String) -> String {
        const WITHHELD: &str = "(part of a secret)";
        /// Below this a match inside a secret is chance: a count of 3
        /// is no part of a token that holds a 3.
        const PIECE_MIN: usize = 4;
        let named = operands.iter().any(|operand| self.names_secret(operand));
        let mut text = text;
        let piece = if named {
            !self.vault.is_form(&text)
        } else {
            text.len() >= PIECE_MIN
                && !self.vault.found_in_text(&text)
                && self.vault.overlaps(&text)
        };
        if piece {
            return WITHHELD.to_owned();
        }
        if self.vault.redact(&mut text).is_err() {
            return WITHHELD.to_owned();
        }
        text
    }

    /// What a check that could not judge says: its message can quote the
    /// `expected` operand, which is withheld where that is a secret's.
    fn told(&self, expected: &KdlValue, (code, why): (Code, String)) -> (Code, String) {
        let withheld = match code {
            _ if !self.names_secret(expected) => return (code, why),
            Code::PatternInvalid => {
                "the pattern (part of a secret) does not compile, or lacks the capture group"
            }
            Code::CountExpectedInvalid => {
                "`count-eq` counts against one nonnegative integer, not (part of a secret)"
            }
            _ => return (code, why),
        };
        (code, withheld.to_owned())
    }

    /// Whether `name.path` reads an export of a fragment that holds a
    /// piece of a secret, or all of its exports with one among them.
    fn exports_piece(&self, name: &str, path: &str) -> bool {
        let path = named_segments(path);
        self.pieces.iter().any(|piece| {
            piece
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('.'))
                .is_some_and(|export| export.split('.').zip(&path).all(|(a, b)| a == *b))
        })
    }

    /// What the step that binds `name` shows of its value.
    fn shown_bound(&self, name: &str, text: String) -> String {
        if self.pieces.contains(name) && !self.vault.is_form(&text) {
            return "(part of a secret)".to_owned();
        }
        text
    }

    /// Mark or unmark `name` as bound from a secret: it is what it was
    /// last bound from.
    fn mark_piece(&mut self, name: &str, piece: bool) {
        if piece {
            self.pieces.insert(name.to_owned());
        } else {
            self.pieces.remove(name);
        }
    }

    /// Whether a reference into a secret reads none of its bytes: how
    /// many a list holds, or the status a server answered. Scrubbed, a
    /// "2" or a "200" would take every such text of the output with it.
    fn tells(&self, written: &str, name: &str) -> bool {
        (matches!(self.lookup(name), Some(Val::List(_))) && written == format!("${{{name}.count}}"))
            // By the value itself: a name bound anew, in a fragment or a
            // loop, is no longer the answer it once was.
            || (written == format!("${{{name}.status}}")
                && self.answers.get(name).is_some_and(|answer| {
                    self.lookup(name).is_some_and(|value| value.render() == *answer)
                }))
    }

    /// Remember what `name` was bound to as an HTTP answer.
    fn note_answer(&mut self, name: &str) {
        if let Some(answer) = self.lookup(name).map(Val::render) {
            self.answers.insert(name.to_owned(), answer);
        }
    }

    /// Whether `operand` references a name bound secret.
    fn names_secret(&self, operand: &KdlValue) -> bool {
        let KdlValue::String(text) = operand else {
            return false;
        };
        let mut at = 0;
        while let Some(reference) = next_reference(text, at) {
            if (self.secret_names.contains(reference.name)
                && !self.tells(&text[reference.open..reference.close], reference.name))
                || self.pieces.contains(reference.name)
                || self.exports_piece(reference.name, reference.path)
            {
                return true;
            }
            at = reference.close;
        }
        false
    }

    /// [`compare_vals`], its error naming the value that is no number.
    fn compared(
        &self,
        (actual, left): (&KdlValue, &Val),
        op: Op,
        (expected, right): (&KdlValue, &Val),
        tol: Option<&str>,
    ) -> Result<bool, (Code, String)> {
        compare_vals(left, op, right, tol).map_err(|(code, why)| {
            let none = |which: &str, operand: &KdlValue, value: &Val| {
                let value = brief(&self.shown(&[operand], value.render()));
                format!("the {which}, {value}, is none")
            };
            let why = if let Some(head) = why.strip_suffix(NO_FIRST) {
                format!("{head}{}", none("first", actual, left))
            } else if let Some(head) = why.strip_suffix(NO_SECOND) {
                format!("{head}{}", none("second", expected, right))
            } else {
                why
            };
            self.told(expected, (code, why))
        })
    }

    /// One `if` or `until` comparison, over the same operand and
    /// operator semantics a check uses.
    fn judge(&self, cond: &Cond) -> Result<bool, (Code, String)> {
        match (self.operand(&cond.actual), self.operand(&cond.expected)) {
            (Ok(left), Ok(right)) => self.compared(
                (&cond.actual, &left),
                cond.op,
                (&cond.expected, &right),
                cond.tol.as_deref(),
            ),
            (Err(why), _) | (_, Err(why)) => Err((Code::UnsetVariable, why)),
        }
    }

    /// What an `until` that did not hold compared, for the error of a
    /// loop that ran out: a long value is told by its length.
    fn last_judged(&self, cond: &Cond) -> String {
        let told = |operand: &KdlValue| {
            let value = self.operand(operand).ok()?;
            let text = match (&value, cond.op) {
                (Val::List(rows), Op::CountEq) => format!("a list of {}", rows.len()),
                _ => value.render(),
            };
            Some(brief(&self.shown(&[operand], text)))
        };
        match (told(&cond.actual), told(&cond.expected)) {
            (Some(left), Some(right)) => {
                format!("; it last compared {left} {} {right}", op_spelling(cond.op))
            }
            _ => String::new(),
        }
    }

    /// A step error: recorded, with the page's remaining steps not
    /// run. An `optional` absorbs a named error into a declared
    /// elision and the walk continues — never a capability refusal,
    /// which says the step cannot run here at all.
    fn failed(
        &mut self,
        error: PageError,
        info: &Info,
        mut detail: Detail,
        started: Instant,
    ) -> Result<Flow, Failure> {
        detail.duration_ms = Some(elapsed_ms(started));
        // A page that hangs lets its wait go when the run is cancelled.
        let let_go = matches!(
            error,
            PageError::TimedOut(..) | PageError::Backend(webprobe_driver::Error::CallDeadline(_))
        ) && crate::interrupt::lock(self.shared).cancel.tripped();
        if let_go {
            self.driver.let_go();
        }
        if let_go || matches!(error, PageError::Cancelled) {
            // A cancelled wait folds into exactly the failure the step
            // boundary produces: no step record, the remaining steps
            // record nothing — one observable interrupt behavior.
            return Err(self.cancelled());
        }
        if matches!(error, PageError::CapabilityRefused(_)) {
            let (code, message) =
                step_error(&error).unwrap_or((Code::DriverCapabilityRefused, error.to_string()));
            return self.error_flow(detail, info, code, message);
        }
        // A selector the page cannot parse is the document's mistake, not
        // something sometimes absent: `optional` never absorbs it.
        if matches!(
            error,
            PageError::Backend(webprobe_driver::Error::Selector(_))
        ) {
            let strict = Info {
                optional: false,
                ..info.clone()
            };
            return self.error_flow(detail, &strict, Code::OperandInvalid, error.to_string());
        }
        // A challenge the solver stopped at is never an `optional` miss,
        // and it is final: the document asked for was not reached, and a
        // re-run would only spend again on the same site.
        if let PageError::ChallengeStopped(stop) = &error {
            crate::solver::log(self.driver.take_solver_log(), &self.vault);
            return self.error_flow_retry(
                detail,
                info,
                Code::NavigationFailed,
                stop.to_string(),
                Some(false),
            );
        }
        let error = self.driver.whose_silence(error);
        match step_error(&error) {
            None => Err(backend_failure(error)),
            Some((code, message)) => {
                // An infra-class code is a run-level condition; riding a
                // step record would contradict the outcome model, and no
                // `optional` may absorb it.
                if code.class() != Exit::Error {
                    return Err(Failure::coded(code, message));
                }
                // Inside a `retry-until` poll an absent target is a
                // condition that has not held yet, never the step's
                // error: the poll ends and the next one reads again.
                if let Some(miss) = self.poll.as_mut()
                    && matches!(
                        code,
                        Code::LocatorZero
                            | Code::AttrAbsent
                            | Code::ValueAbsent
                            | Code::FieldAbsent
                    )
                {
                    *miss = Some(message);
                    return Ok(Flow::Abort(Abort::Miss));
                }
                if info.optional {
                    // A miss is a declared elision only: the remainder
                    // of the document runs against actual page state
                    // and fails on its own checks.
                    Ok(self.optional_miss(detail, code, message, started))
                } else {
                    let lost = match &error {
                        PageError::LocatorZero(_) | PageError::LocatorOrdinalRange(_, _, 0) => true,
                        PageError::TimedOut(what, _) => {
                            what.starts_with("the download") || what.contains("nothing matched it")
                        }
                        _ => false,
                    };
                    let moved = lost.then(|| self.moved_on()).flatten().unwrap_or_default();
                    self.error_flow(detail, info, code, format!("{message}{moved}"))
                }
            }
        }
    }

    /// Where the page is, when it is no longer where the last navigation
    /// step left it: a click may have opened a sign-in or an error page,
    /// and a locator that matches nothing there is not itself at fault.
    fn moved_on(&mut self) -> Option<String> {
        let url = self.driver.page_url().ok()?;
        let moved = match &self.landed {
            Some(landed) => other_document(landed, &url),
            None if url == "about:blank" && !self.blank_meant => {
                return Some(format!("; {UNOPENED}"));
            }
            None => !url.starts_with("about:"),
        };
        let since = self.landed.as_ref().map_or("", |_| " by now");
        let shown = self.shown(&[], url);
        moved.then(|| {
            format!(
                "; the page is at {}{since}",
                webprobe_report::operand_head(&shown)
            )
        })
    }

    /// Whether the page is the blank one every page begins as, with
    /// nothing written into it: that an element is not there says nothing
    /// of the page the document means.
    fn unopened(&mut self) -> bool {
        self.landed.is_none()
            && !self.blank_meant
            && self.driver.page_url().is_ok_and(|url| url == "about:blank")
            && matches!(self.driver.count("css=body *"), Ok(0))
            && !self
                .driver
                .read_element("css=body", ElementKind::Text)
                .is_ok_and(|text| !text.is_empty())
    }

    /// A secret under the floor, refused before it binds. An
    /// `optional` step absorbs the refusal into a declared elision and
    /// the walk continues with the name unbound, so a later use errors.
    fn short_secret(
        &mut self,
        detail: Detail,
        info: &Info,
        started: Instant,
        why: String,
    ) -> Result<Flow, Failure> {
        if info.optional {
            Ok(self.optional_miss(detail, Code::SecretTooShort, why, started))
        } else {
            self.error_flow(detail, info, Code::SecretTooShort, why)
        }
    }

    /// Record an `optional` step's named error as a warn carrying a
    /// declared elision; the walk continues.
    fn optional_miss(
        &mut self,
        detail: Detail,
        code: Code,
        message: String,
        started: Instant,
    ) -> Flow {
        let mut detail = detail;
        detail.observed = Some(message);
        detail.duration_ms = Some(elapsed_ms(started));
        let record = Record::new(Status::Warn, None)
            .with_detail(detail)
            .with_code(code)
            .with_elision(Elision::OptionalMiss { code });
        self.record(record);
        Flow::Next
    }

    /// Record an errored step and abort its sequence.
    fn error_flow(
        &mut self,
        detail: Detail,
        info: &Info,
        code: Code,
        message: String,
    ) -> Result<Flow, Failure> {
        let retry = cause_retry(code, &message);
        self.error_flow_retry(detail, info, code, message, retry)
    }

    /// An errored step whose cause, not only its code, says whether a
    /// re-run may end differently.
    fn error_flow_retry(
        &mut self,
        detail: Detail,
        info: &Info,
        code: Code,
        message: String,
        retry: Option<bool>,
    ) -> Result<Flow, Failure> {
        // A check that could not judge is a check all the same.
        let check = match info.name.as_str() {
            "expect" | "expect-all-matches" => Some(Check::Expect),
            "expect-fields" => Some(Check::ExpectFieldsRow),
            "expect-focused" => Some(Check::ExpectFocused),
            "expect-ordered" => Some(Check::ExpectOrdered),
            "expect-same-set" => Some(Check::ExpectSameSet),
            "until" => Some(Check::RepeatUntil),
            _ => None,
        };
        let mut detail = detail;
        detail.observed = Some(message);
        let mut record = Record::new(Status::Error, check)
            .with_detail(detail)
            .with_code(code);
        if let Some(retry) = retry {
            record = record.with_retryable(retry);
        }
        self.record(record);
        Ok(Flow::Abort(Abort::Error))
    }

    /// The record of a step that never ran, with a named cause.
    fn not_run_cause(&mut self, step: &Step, cause: NotRunCause) {
        if let Step::If {
            then, otherwise, ..
        } = step
        {
            for child in then {
                self.not_run_cause(child, cause);
            }
            for child in otherwise {
                self.not_run_cause(child, cause);
            }
            return;
        }
        if is_container(step) {
            if let Some(children) = children_of(step) {
                for child in children {
                    self.not_run_cause(child, cause);
                }
            }
            return;
        }
        self.not_run_as(step, Some(cause));
    }

    fn not_run_as(&mut self, step: &Step, cause: Option<NotRunCause>) {
        let info = info(step);
        let detail = self.detail(&info);
        let check = match step {
            Step::Expect { .. } | Step::ExpectAllMatches { .. } => Some(Check::Expect),
            Step::ExpectFocused { .. } => Some(Check::ExpectFocused),
            Step::ExpectOrdered { .. } => Some(Check::ExpectOrdered),
            Step::ExpectSameSet { .. } => Some(Check::ExpectSameSet),
            _ => None,
        };
        // A step that never ran still records a duration: zero, the
        // time it took.
        let mut record = Record::new(Status::NotRun, check)
            .with_detail(detail)
            .with_duration(0);
        if let Some(cause) = cause {
            record = record.with_not_run_cause(cause);
        }
        self.record(record);
    }

    fn detail(&self, info: &Info) -> Detail {
        let mut detail = Detail::default();
        let groups = if self.groups.is_empty() {
            String::new()
        } else {
            format!("/{}", self.groups.join("/"))
        };
        detail.path = format!("page{groups}/{}:{}", info.name, info.site.line);
        detail.line = Some(info.site.line);
        detail.node = info.name.clone();
        // A label names its item inside a loop: its references take
        // their values where they resolve, and stay as written where
        // they do not, so a label never fails its step.
        detail.label = info
            .label
            .as_deref()
            .map(|label| self.interp(label).unwrap_or_else(|_| label.to_owned()));
        detail.class = Some(self.class.clone());
        detail.started_ms = started_ms();
        detail
    }

    /// Push one record, then its event, and teach the lease that steps
    /// ran under this grant. A record inside a matrix cell sits in it.
    fn record(&mut self, record: Record) {
        let mut record = self.account_capture(record);
        if let Some(cell) = self.cell {
            record = record.in_cell(cell);
        }
        self.report.push(record);
        if !self.executed {
            self.executed = true;
            crate::interrupt::lock(self.shared).executed = true;
        }
        if let Some(last) = self.report.steps().last() {
            let step = Event::step(last.clone());
            self.keep(step);
        }
    }

    /// A branch, loop-iteration or matrix-cell boundary on the event
    /// stream: no record, nothing judged, only where the walk went.
    fn flow_note(&mut self, text: String) {
        self.keep(Event::note(webprobe_report::NoteKind::Flow, text));
    }

    /// Keep one event for the verdict, and where a signal's watcher
    /// finds it. A session streams its steps instead.
    fn keep(&mut self, event: Event) {
        if self.session.is_none() {
            crate::interrupt::lock(self.shared)
                .walked
                .push(event.clone());
        }
        self.events.push(event);
    }

    fn interrupted(&self) -> Result<(), Failure> {
        let mut run = crate::interrupt::lock(self.shared);
        if let Some(fault) = run.fault.take() {
            return Err(fault);
        }
        if run.run_deadline {
            return Err(Failure::run_timeout());
        }
        if run.session_deadline {
            return Err(Failure::session_timeout());
        }
        if let Some(target) = run.session_command_deadline.take() {
            return Err(Failure::command_timeout(&target));
        }
        if let Some(target) = run.session_cancel.take() {
            let violation = std::mem::take(&mut run.session_cancel_violation);
            return Err(Failure::session_cancelled(&target, violation));
        }
        Ok(())
    }

    /// The failure a cancelled driver wait folds into: the boundary
    /// flags in [`Interp::interrupted`]'s own order, since the token
    /// trips only beside the flag that spells the failure. An armed
    /// token no flag mirrors is infra, never a pass.
    fn cancelled(&self) -> Failure {
        match self.interrupted() {
            Err(failure) => failure,
            Ok(()) => Failure::infra("a cancelled wait observed no session abort state".to_owned()),
        }
    }

    /// Carry the segment's top-level bindings into the session scope:
    /// every name the walk bound beyond the ones it was seeded with,
    /// with the secrecy the walk marked them by.
    fn harvest(&mut self, scope: &mut SessionScope) {
        scope.allowed.clone_from(&self.external_allow);
        let Some(frame) = self.scopes.first() else {
            return;
        };
        // Captures and `let` names are the segment's own; only what a
        // `set` bound outlives it.
        for name in &self.persisted {
            if let Some(value) = frame.get(name) {
                // A piece is as secret to the commands that follow.
                let secret = self.secret_names.contains(name) || self.pieces.contains(name);
                scope.bindings.insert(name.clone(), (value.clone(), secret));
            }
        }
    }

    /// A `secret=#true` read that binds no name is as secret as one that
    /// does: its value joins the vault under the step's own name, and one
    /// too short for the vault is not shown.
    fn conceal(&self, info: &Info, secret: bool, value: &Val, detail: &mut Detail) {
        if !secret || info.capture.is_some() {
            return;
        }
        let shown = value.render();
        if shown.len() >= SECRET_FLOOR {
            self.vault.bind(&info.name, SecretSource::Capture, &shown);
        } else if detail.observed.as_deref() == Some(shown.as_str()) {
            detail.observed = Some(format!("«secret:{}»", info.name));
        }
    }

    /// Bind one name in the innermost scope, registering a secret with
    /// the funnel when the binding is one.
    fn bind(&mut self, name: &str, value: Val, source: Option<SecretSource>) {
        if let Some(source) = source {
            self.vault.bind(name, source, &value.render());
            self.secret_names.insert(name.to_owned());
        }
        if let Some(frame) = self.scopes.last_mut() {
            frame.insert(name.to_owned(), value);
        }
    }

    /// Carry a closed loop frame's bindings, but `skip`, into the
    /// enclosing scope. Vet refused any name the enclosing scopes
    /// already hold, so nothing is overwritten.
    fn escape(&mut self, frame: BTreeMap<String, Val>, skip: Option<&str>) {
        if let Some(outer) = self.scopes.last_mut() {
            for (name, value) in frame {
                if Some(name.as_str()) != skip {
                    outer.entry(name).or_insert(value);
                }
            }
        }
    }

    /// Bind an `each` iteration's item and index in the loop's frame.
    fn bind_loop(&mut self, item: &str, index: &Option<String>, at: usize, value: Val) {
        if let Some(frame) = self.scopes.last_mut() {
            frame.insert(item.to_owned(), value);
            if let Some(index) = index {
                frame.insert(index.clone(), Val::Scalar(Scalar::Str(at.to_string())));
            }
        }
    }

    /// Look one name up through the scope stack.
    fn lookup(&self, name: &str) -> Option<&Val> {
        self.scopes.iter().rev().find_map(|frame| frame.get(name))
    }

    /// One template: whole references become their value, embedded
    /// ones splice in place; every reference must resolve.
    fn interp(&self, text: &str) -> Result<String, String> {
        if !text.contains("${") {
            return Ok(text.to_owned());
        }
        let whole = whole_reference(text);
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        while let Some(reference) = next_reference(text, at) {
            out.push_str(&text[at..reference.open]);
            let value = self.resolve(reference.name, reference.path)?;
            let rendered = match reference.filter {
                None => value.render(),
                Some("url") => webprobe_report::url_encode(&value.render()),
                Some("path") => webprobe_report::path_segment(&value.render()).ok_or_else(|| {
                    format!(
                        "`${{{}|path}}` is empty, `.` or `..`: as a path segment it would move the address",
                        reference.name
                    )
                })?,
                // Vet refuses any other filter; one reaching the run is
                // never rendered as if it were absent.
                Some(other) => return Err(format!("`|{other}` is no filter")),
            };
            // How many a list holds is no secret's bytes, and a scrubbed
            // "2" would take every 2 of the output with it.
            let told = self.tells(&text[reference.open..reference.close], reference.name);
            if self.secret_names.contains(reference.name) && whole.is_none() && !told {
                self.taint(reference.name, &out, &rendered, &text[reference.close..]);
            }
            out.push_str(&rendered);
            at = reference.close;
        }
        out.push_str(&text[at..]);
        Ok(out)
    }

    /// A derived value that carries a secret's bytes: the funnel scrubs
    /// its forms like the literal's.
    fn taint(&self, name: &str, before: &str, rendered: &str, after: &str) {
        let derived = format!("{before}{rendered}{after}");
        self.vault.taint(name, &derived);
    }

    /// Whether `text` holds a reference to an entry the data lacks: a
    /// path whose field or index is not there. A name nothing bound, a
    /// path through a scalar and a null are not absences: only a key or
    /// an index that is missing from a value that has the others is.
    fn absent(&self, text: &str) -> bool {
        let mut at = 0;
        while let Some(reference) = next_reference(text, at) {
            at = reference.close;
            if reference.path.is_empty() || self.lookup(reference.name).is_none() {
                continue;
            }
            if self
                .try_resolve(reference.name, reference.path)
                .is_err_and(|miss| miss.absent)
            {
                return true;
            }
        }
        false
    }

    /// One `${name.path}` against the scope stack.
    fn resolve(&self, name: &str, path: &str) -> Result<Val, String> {
        self.try_resolve(name, path).map_err(|miss| miss.why)
    }

    /// [`Self::resolve`], saying whether a miss is an absent entry.
    fn try_resolve(&self, name: &str, path: &str) -> Result<Val, Miss> {
        let value = self.lookup(name).ok_or_else(|| {
            Miss::from(match self.unset_params.get(name) {
                // A secret on a command line is one every process reads.
                Some(true) => format!(
                    "`${{{name}}}` is a secret param with no value: pass `--set-env \
                     {name}=<variable>`"
                ),
                Some(false) => format!(
                    "`${{{name}}}` is a param with no value: pass `--set {name}=<value>`, or \
                     declare it with one, `param {name} \"<value>\"`"
                ),
                None => format!("`${{{name}}}` is not bound at this point in the run"),
            })
        })?;
        let mut value = value.clone();
        let mut rest = path;
        // Field and index segments interleave — `${rows[0].name}` is one
        // path — so both prefixes are taken in one loop, never two
        // passes that strand a trailing segment of the other kind.
        while !rest.is_empty() {
            // One field segment: `.name`, a nested `.${ref}` or a quoted
            // `["any key"]`, each naming one entry of an object or row.
            let named = if let Some(after) = rest.strip_prefix('.') {
                let end = after.find(['.', '[']).unwrap_or(after.len());
                let field = &after[..end];
                // A path segment may itself be a reference — a field whose
                // name the run bound, such as a token's custom-property
                // name read out of a capture.
                let field = if field.contains("${") {
                    match self.interp(field) {
                        Ok(resolved) => resolved,
                        Err(why) => {
                            return Err(format!("`${{{name}}}` names its field by {why}").into());
                        }
                    }
                } else {
                    field.to_owned()
                };
                Some((field, &after[end..]))
            } else if let Some((key, next)) =
                rest.strip_prefix('[').and_then(webprobe_plan::quoted_field)
            {
                Some((key.to_owned(), next))
            } else {
                None
            };
            // The part of the path that did resolve.
            let name = format!("{name}{}", &path[..path.len() - rest.len()]);
            if let Some((field, next)) = named {
                value = match value {
                    Val::Namespace(fields) => {
                        fields.get(field.as_str()).cloned().ok_or_else(|| {
                            let has: Vec<&str> = fields.keys().map(|key| key.as_ref()).collect();
                            Miss::absent(format!("`${{{name}}}` binds no `{field}`{}", but(&has)))
                        })?
                    }
                    Val::Row(row) => row
                        .field(field.as_str())
                        .map(|text| Val::Scalar(Scalar::Str(text.to_owned())))
                        .ok_or_else(|| {
                            let has = match &row {
                                Row::Record(fields) => {
                                    fields.iter().map(|(field, _)| field.as_str()).collect()
                                }
                                Row::Item(_) => Vec::new(),
                            };
                            let but = but(&has);
                            Miss::absent(format!("`${{{name}}}` binds no `{field}` field{but}"))
                        })?,
                    Val::List(rows) if field == "count" => {
                        Val::Scalar(Scalar::Str(rows.len().to_string()))
                    }
                    Val::List(rows) => {
                        let first = match rows.first() {
                            Some(Row::Record(fields)) => {
                                let has: Vec<&str> =
                                    fields.iter().map(|(field, _)| field.as_str()).collect();
                                format!(", each with {}", has.join(", "))
                            }
                            _ => String::new(),
                        };
                        return Err(format!(
                            "`${{{name}}}` is a list of {}{first}, so `.{field}` names nothing: \
                             take one by its place, as `${{{name}[0]…}}`, or each in turn with \
                             `each`",
                            rows.len()
                        )
                        .into());
                    }
                    _ => {
                        return Err(format!(
                            "`${{{name}}}` is a scalar, so `.{field}` names nothing"
                        )
                        .into());
                    }
                };
                rest = next;
                continue;
            } else if let Some(after) = rest.strip_prefix('[') {
                let end = after.find(']').ok_or_else(|| {
                    Miss::from(format!("`${{{name}}}` opens an index it never closes"))
                })?;
                let at: usize = after[..end]
                    .parse()
                    .map_err(|_| Miss::from(format!("`${{{name}}}` indexes with a non-number")))?;
                value = match value {
                    Val::List(rows) => {
                        let holds = rows.len();
                        rows.into_iter().nth(at).map(Val::Row).ok_or_else(|| {
                            let rows = match holds {
                                0 => "is empty".to_owned(),
                                1 => "holds one row, `[0]`".to_owned(),
                                n => format!("holds {n} rows, counted from `[0]`"),
                            };
                            Miss::absent(format!("`${{{name}}}` {rows}, so `[{at}]` names none"))
                        })?
                    }
                    _ => {
                        return Err(format!(
                            "`${{{name}}}` is not a list, so `[{at}]` names nothing"
                        )
                        .into());
                    }
                };
                rest = &after[end + 1..];
                continue;
            }
            return Err(format!("`${{{name}{rest}}}` is not a name with an optional path").into());
        }
        Ok(value)
    }

    /// One navigation URL: resolved against the header's `base`, whose
    /// own references resolve first.
    fn resolve_url(&self, template: &str) -> Result<String, (Code, String)> {
        let unset = |why| (Code::UnsetVariable, why);
        let resolved = self.interp(template).map_err(unset)?;
        let base = match &self.base {
            Some(base) => Some(self.interp(base).map_err(unset)?),
            None => None,
        };
        resolve_url(base.as_deref(), &resolved)
    }

    /// One operand, its whole `${name}` reference resolved when it is
    /// one and its embedded references spliced when it is not.
    fn operand(&self, value: &KdlValue) -> Result<Val, String> {
        match value {
            KdlValue::String(text) => {
                if let Some(name) = whole_reference(text) {
                    let value = self.resolve(name, reference_path(text))?;
                    // A loop variable holding one item compares as that
                    // item's scalar.
                    return Ok(match value {
                        Val::Row(Row::Item(scalar)) => Val::Scalar(scalar),
                        other => other,
                    });
                }
                // A whole reference with a path, such as `${page.links}`,
                // that names a list is that list, as vet reads it for
                // the list modes; any other value keeps its text.
                if let Some(reference) = next_reference(text, 0)
                    && reference.open == 0
                    && reference.close == text.len()
                    && reference.filter.is_none()
                    && let Val::List(rows) = self.resolve(reference.name, reference.path)?
                {
                    return Ok(Val::List(rows));
                }
                self.interp(text).map(|text| Val::Scalar(Scalar::Str(text)))
            }
            KdlValue::Number(spelled) => Ok(Val::Scalar(Scalar::Str(webprobe_plan::plain_number(
                spelled,
            )))),
            KdlValue::Bool(flag) => Ok(Val::Scalar(Scalar::Bool(*flag))),
            KdlValue::Null => Ok(Val::Scalar(Scalar::Null)),
            _ => Err("the operand is not a scalar".to_owned()),
        }
    }

    /// A `let` or `set` value: the operand, or the `default=` in its
    /// place when a reference in it names an entry the data lacks. Only
    /// that: a name nothing bound, a path that does not fit the value
    /// and a null that is there are the errors and the value they were.
    fn operand_or_default(
        &self,
        value: &KdlValue,
        default: Option<&KdlValue>,
    ) -> Result<Val, String> {
        match (self.operand(value), default) {
            (Err(_), Some(default)) if matches!(value, KdlValue::String(text) if self.absent(text)) => {
                self.operand(default)
            }
            (bound, _) => bound,
        }
    }

    /// The `expect-fields` operand: a whole reference with a path, such
    /// as `${home.headers}`, resolves to the structured value it names
    /// rather than to its rendered text.
    fn record_operand(&self, value: &KdlValue) -> Result<Val, String> {
        if let KdlValue::String(text) = value
            && let Some(reference) = next_reference(text, 0)
            && reference.open == 0
            && reference.close == text.len()
            && !reference.path.is_empty()
            && reference.filter.is_none()
        {
            return self.resolve(reference.name, reference.path);
        }
        self.operand(value)
    }

    fn scalar(&self, value: &KdlValue) -> Result<Scalar, String> {
        match self.operand(value)? {
            Val::Scalar(scalar) => Ok(scalar),
            _ => Err("the operand is a list".to_owned()),
        }
    }

    /// One scalar operand of a check, a failure under its own code.
    fn scalar_operand(&self, value: &KdlValue) -> Result<Scalar, (Code, String)> {
        match self.operand(value) {
            Ok(Val::Scalar(scalar)) => Ok(scalar),
            Ok(_) => Err((Code::OperandInvalid, "the operand is a list".to_owned())),
            Err(why) => Err((Code::UnsetVariable, why)),
        }
    }

    fn operands(&self, actual: &KdlValue, expected: &KdlValue) -> Result<(Val, Val), String> {
        Ok((self.operand(actual)?, self.operand(expected)?))
    }

    /// The bytes vet read for the file the step at `site` delivers. Vet
    /// refused any it could not read, so a miss is the plan and the run
    /// disagreeing, never a document error.
    fn delivered(&self, site: &Site, info: &Info, path: &str) -> Result<Vec<u8>, Failure> {
        self.interp(path)
            .ok()
            .and_then(|path| self.hosts.bytes(site, &path))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                Failure::infra(format!(
                    "`{}` at line {} delivers {path:?}, which was not read before the lease",
                    info.name, site.line
                ))
            })
    }

    /// The canonical path of one `upload` file. The browser takes the
    /// file by path, so it is read again here and must still hold the
    /// bytes vet digested; anything else fails the run as
    /// infrastructure.
    fn upload_path(&self, site: &Site, info: &Info, path: &str) -> Result<PathBuf, Failure> {
        let unread = || {
            Failure::infra(format!(
                "`{}` at line {} uploads {path:?}, which was not read before the lease",
                info.name, site.line
            ))
        };
        let rendered = self.interp(path).map_err(|_| unread())?;
        let digest = self
            .hosts
            .upload_digest(site, &rendered)
            .ok_or_else(unread)?;
        let real = self
            .root
            .join(&rendered)
            .canonicalize()
            .ok()
            .filter(|real| real.starts_with(&self.root));
        let now = real
            .as_ref()
            .and_then(|real| std::fs::read(real).ok())
            .map(|bytes| crate::input::sha256(&bytes));
        match (real, now) {
            (Some(real), Some(now)) if now == digest => Ok(real),
            _ => Err(Failure::infra(format!(
                "`{}` at line {}: {rendered:?} no longer holds the bytes vet read before the lease",
                info.name, site.line
            ))),
        }
    }

    /// The run's verdict from its records, the leak scan over its
    /// events deciding beside them.
    fn finish(mut self, withheld_out: Option<&mut Vec<String>>) -> Result<Vetted, Failure> {
        // The last guard observations before the verdict is decided.
        self.fire_guards()?;
        // The `har` header's declared artifact lands before the verdict,
        // so a green run never lacks its file.
        self.write_har()?;
        let bound = self.vault.len() as u32;
        let mut hits = self.vault.scan(&self.events).map_err(|_| {
            Failure::coded(
                Code::RedactionFailed,
                "secret bytes survived redaction".to_owned(),
            )
        })?;
        let withheld = self.scan_capture_files()?;
        hits += withheld.len() as u32;
        if let Some(out) = withheld_out {
            out.clone_from(&withheld);
        }
        self.report.leak_hits(hits);
        let mut meta = RunMeta::default();
        meta.runid = self.runid.clone();
        meta.class = Some(self.class.clone());
        meta.class_source = Some(self.class_source.clone());
        meta.duration_ms = elapsed_ms(self.started);
        meta.queued_ms = self.queued_ms;
        meta.queue_outcome = Some(webprobe_report::QueueOutcome::Granted);
        meta.leak_scan = Some(if bound == 0 {
            LeakScan::NotApplicable
        } else if hits > 0 {
            LeakScan::Hit(hits)
        } else {
            LeakScan::Clean
        });
        meta.secrets_bound = Some(bound);
        // A persistent profile leaves with the run's own jar state; the
        // verdict discloses what it carries by name and domain only,
        // never a value, so the fingerprint has nothing to redact.
        if self.persistent {
            let cookies = self
                .driver
                .profile_jar()
                .map_err(|error| Failure::infra(format!("the profile jar: {error}")))?;
            let mut jar: Vec<String> = cookies
                .iter()
                .map(|cookie| format!("{}@{}", cookie.name, cookie.domain))
                .collect();
            jar.sort();
            jar.dedup();
            meta.jar_fingerprint = Some(jar);
        }
        let (verdict, summary) = self
            .report
            .summary(meta)
            .map_err(|why| Failure::infra(format!("the outcome model refused the run: {why}")))?;
        Ok(Vetted {
            events: std::mem::take(&mut self.events),
            verdict: VerdictRecord::from_summary(&verdict, &summary),
        })
    }
}

/// The parts of one step its record needs.
#[derive(Clone, Debug)]
struct Info {
    site: Site,
    name: String,
    label: Option<String>,
    optional: bool,
    timeout_ms: Option<u64>,
    capture: Option<String>,
    secret: bool,
    show: SchemaShow,
}

fn info(step: &Step) -> Info {
    Info {
        site: site_of(step).clone(),
        name: name_of(step).to_owned(),
        label: label_of(step).map(str::to_owned),
        optional: optional_of(step),
        timeout_ms: timeout_of(step),
        capture: capture_of(step).map(str::to_owned),
        secret: secret_of(step),
        show: show_of(step),
    }
}

/// The `save=` a saveable read declared.
fn save_of(step: &Step) -> Option<bool> {
    match step {
        Step::PageRead { save, .. }
        | Step::ElementRead { save, .. }
        | Step::HtmlRead { save, .. }
        | Step::AttrRead { save, .. }
        | Step::Eval { save, .. } => *save,
        // On an appending read `save=` belongs to the accumulation.
        Step::ListRead { save, append, .. } => save.filter(|_| append.is_none()),
        _ => None,
    }
}

/// Whether any step of the body reads the main document as received.
fn has_source_read(steps: &[Step]) -> bool {
    steps.iter().any(|step| {
        matches!(step, Step::HtmlRead { source: true, .. })
            || children_of(step).is_some_and(has_source_read)
            || matches!(step, Step::If { then, otherwise, .. }
                if has_source_read(then) || has_source_read(otherwise))
    })
}

/// Whether any step of the body routes requests or watches for one.
fn hears_requests(steps: &[Step]) -> bool {
    steps.iter().any(|step| {
        matches!(step, Step::Route { .. } | Step::NoRequest { .. })
            || children_of(step).is_some_and(hears_requests)
            || matches!(step, Step::If { then, otherwise, .. }
                if hears_requests(then) || hears_requests(otherwise))
    })
}

/// The floor a `list` or `count` read declared with `min=` and what it
/// produced, when it produced less.
fn below_min(step: &Step, value: &Val) -> Option<(u64, u64)> {
    let (min, got) = match (step, value) {
        (Step::ListRead { min: Some(min), .. }, Val::List(rows))
        | (
            Step::HtmlRead {
                all: true,
                min: Some(min),
                ..
            },
            Val::List(rows),
        ) => (*min, u64::try_from(rows.len()).unwrap_or(u64::MAX)),
        (Step::Count { min: Some(min), .. }, Val::Scalar(Scalar::Str(count))) => {
            (*min, count.parse::<u64>().ok()?)
        }
        _ => return None,
    };
    (got < min).then_some((min, got))
}

fn is_container(step: &Step) -> bool {
    children_of(step).is_some() || matches!(step, Step::If { .. })
}

/// Every `provider` step a body of steps holds, each name with the site
/// it was written at: the names a vet checks against the session's
/// claims and the manifest, before the lease.
pub(crate) fn provider_calls(steps: &[Step]) -> Vec<(String, Site)> {
    webprobe_vet::provider_calls(steps)
}

/// Every `secret` step a body of steps holds that names a command
/// source: the source's name, the reference and its site. These are
/// the declarations a session checks against its manifest, as it
/// checks a provider's name against its claims.
pub(crate) fn secret_sources(steps: &[Step]) -> Vec<(String, String, Site)> {
    webprobe_vet::secret_sources(steps)
}

/// Whether requests of this `type=` are, or may be, of the kinds the light
/// engine never sends.
fn unasked_on_light(kind: Option<&str>) -> bool {
    kind.is_none_or(|kind| {
        !["document", "xhr", "fetch", "script", "websocket"]
            .iter()
            .any(|sent| kind.eq_ignore_ascii_case(sent))
    })
}

/// Every `lighthouse` step of the program, by site: each runs its own
/// browser, outside the launch `--map-host` configures.
pub(crate) fn lighthouse_sites(steps: &[Step]) -> Vec<Site> {
    fn walk(steps: &[Step], found: &mut Vec<Site>) {
        for step in steps {
            if let Step::Lighthouse { site, .. } = step {
                found.push(site.clone());
            }
            if let Some(children) = children_of(step) {
                walk(children, found);
            }
            if let Step::If {
                then, otherwise, ..
            } = step
            {
                walk(then, found);
                walk(otherwise, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(steps, &mut found);
    found
}

pub(crate) fn children_of(step: &Step) -> Option<&[Step]> {
    step.children()
}

pub(crate) fn site_of(step: &Step) -> &Site {
    match step {
        Step::Context { site, .. }
        | Step::Page { site, .. }
        | Step::ClosePage { site, .. }
        | Step::Http { site, .. }
        | Step::Fetch { site, .. }
        | Step::Response { site, .. }
        | Step::Navigation { site, .. }
        | Step::NoRequest { site, .. }
        | Step::Download { site, .. }
        | Step::Popup { site, .. }
        | Step::StorageRead { site, .. }
        | Step::CookiesRead { site, .. }
        | Step::ConsoleRead { site, .. }
        | Step::Provider { site, .. }
        | Step::SetCookie { site, .. }
        | Step::LoadCookies { site, .. }
        | Step::ClearCookies { site, .. }
        | Step::ExtraHeaders { site, .. }
        | Step::Route { site, .. }
        | Step::Viewport { site, .. }
        | Step::Emulate { site, .. }
        | Step::Goto { site, .. }
        | Step::History { site, .. }
        | Step::WaitLoad { site, .. }
        | Step::Wait { site, .. }
        | Step::WaitNetworkIdle { site, .. }
        | Step::WaitAnimations { site, .. }
        | Step::WaitFonts { site, .. }
        | Step::WaitText { site, .. }
        | Step::WaitUrl { site, .. }
        | Step::WaitAtLeast { site, .. }
        | Step::RetryUntil { site, .. }
        | Step::PageRead { site, .. }
        | Step::ElementRead { site, .. }
        | Step::HtmlRead { site, .. }
        | Step::AttrRead { site, .. }
        | Step::ListRead { site, .. }
        | Step::Count { site, .. }
        | Step::StyleRead { site, .. }
        | Step::BoxRead { site, .. }
        | Step::OverflowRead { site, .. }
        | Step::HitTest { site, .. }
        | Step::ClsRead { site, .. }
        | Step::StabilityArm { site, .. }
        | Step::StabilityRead { site, .. }
        | Step::Axe { site, .. }
        | Step::Lighthouse { site, .. }
        | Step::Screenshot { site, .. }
        | Step::Pixels { site, .. }
        | Step::Eval { site, .. }
        | Step::InitScript { site, .. }
        | Step::Click { site, .. }
        | Step::Fill { site, .. }
        | Step::Press { site, .. }
        | Step::Target { site, .. }
        | Step::Blur { site, .. }
        | Step::Scroll { site, .. }
        | Step::Select { site, .. }
        | Step::Upload { site, .. }
        | Step::MousePath { site, .. }
        | Step::Wheel { site, .. }
        | Step::Mutate { site, .. }
        | Step::SetAttr { site, .. }
        | Step::RemoveAttr { site, .. }
        | Step::ExpectFocused { site, .. }
        | Step::InFrame { site, .. }
        | Step::Expect { site, .. }
        | Step::ExpectAllMatches { site, .. }
        | Step::ExpectFields { site, .. }
        | Step::ExpectOrdered { site, .. }
        | Step::ExpectSameSet { site, .. }
        | Step::Let { site, .. }
        | Step::ConstFrom { site, .. }
        | Step::ReadFile { site, .. }
        | Step::Glob { site, .. }
        | Step::Env { site, .. }
        | Step::Secret { site, .. }
        | Step::Group { site, .. }
        | Step::If { site, .. }
        | Step::Each { site, .. }
        | Step::Repeat { site, .. }
        | Step::Matrix { site, .. }
        | Step::Include { site, .. }
        | Step::Print { site, .. }
        | Step::Unimplemented { site, .. } => site,
    }
}

/// Whether an `http` step's observed answer (`<status> <url>`) is 2xx:
/// a saved error page is not a capture.
fn saved_status_is_success(observed: Option<&str>) -> bool {
    observed
        .and_then(|text| text.split(' ').next())
        .and_then(|status| status.parse::<u16>().ok())
        .is_some_and(|status| (200..300).contains(&status))
}

pub(crate) fn name_of(step: &Step) -> &str {
    match step {
        Step::Context { .. } => "context",
        Step::Page { .. } => "page",
        Step::ClosePage { .. } => "close-page",
        Step::Http { .. } => "http",
        Step::Fetch { .. } => "fetch",
        Step::Response { .. } => "response",
        Step::Navigation { .. } => "navigation",
        Step::NoRequest { .. } => "expect-no-request",
        Step::Download { .. } => "download",
        Step::Popup { .. } => "popup",
        Step::StorageRead { .. } => "storage",
        Step::CookiesRead { .. } => "cookies",
        Step::ConsoleRead { .. } => "console",
        Step::Provider { .. } => "provider",
        Step::SetCookie { .. } => "set-cookie",
        Step::LoadCookies { .. } => "load-cookies",
        Step::ClearCookies { .. } => "clear-cookies",
        Step::ExtraHeaders { .. } => "extra-headers",
        Step::Route { .. } => "route",
        Step::Viewport { .. } => "viewport",
        Step::Emulate { .. } => "emulate",
        Step::Goto { .. } => "goto",
        Step::History { which, .. } => match which {
            History::Reload => "reload",
            History::Back => "back",
            History::Forward => "forward",
        },
        Step::WaitLoad { .. } => "wait-load",
        Step::Wait { .. } => "wait",
        Step::WaitNetworkIdle { .. } => "wait-network-idle",
        Step::WaitAnimations { .. } => "wait-animations-settled",
        Step::WaitFonts { .. } => "wait-fonts",
        Step::WaitText { .. } => "wait-text",
        Step::WaitUrl { .. } => "wait-url",
        Step::WaitAtLeast { .. } => "wait-at-least",
        Step::RetryUntil { .. } => "retry-until",
        Step::PageRead { title, .. } => {
            if *title {
                "title"
            } else {
                "url"
            }
        }
        Step::ElementRead { kind, .. } => match kind {
            ElementKind::Text => "text",
            ElementKind::Value => "value",
            ElementKind::Natural => "natural",
        },
        Step::HtmlRead { .. } => "html",
        Step::AttrRead { .. } => "attr",
        Step::ListRead { .. } => "list",
        Step::Count { .. } => "count",
        Step::StyleRead { .. } => "style",
        Step::BoxRead { .. } => "box",
        Step::OverflowRead { .. } => "overflow-x",
        Step::HitTest { .. } => "hit-test",
        Step::ClsRead { .. } => "cls",
        Step::StabilityArm { .. } => "stability-arm",
        Step::StabilityRead { .. } => "stability",
        Step::Axe { .. } => "axe",
        Step::Lighthouse { .. } => "lighthouse",
        Step::Screenshot { .. } => "screenshot",
        Step::Pixels { .. } => "pixels",
        Step::Eval { .. } => "eval",
        Step::InitScript { .. } => "init-script",
        Step::Click { .. } => "click",
        Step::Fill { .. } => "fill",
        Step::Press { .. } => "press",
        Step::Target { which, .. } => which.spelling(),
        Step::Blur { .. } => "blur",
        Step::Scroll { .. } => "scroll",
        Step::Select { .. } => "select",
        Step::Upload { .. } => "upload",
        Step::MousePath { .. } => "mouse-path",
        Step::Wheel { .. } => "wheel",
        Step::Mutate { hide, .. } => {
            if *hide {
                "hide"
            } else {
                "remove"
            }
        }
        Step::SetAttr { .. } => "set-attr",
        Step::RemoveAttr { .. } => "remove-attr",
        Step::ExpectFocused { .. } => "expect-focused",
        Step::InFrame { .. } => "in-frame",
        Step::Expect { .. } => "expect",
        Step::ExpectAllMatches { .. } => "expect-all-matches",
        Step::ExpectFields { .. } => "expect-fields",
        Step::ExpectOrdered { .. } => "expect-ordered",
        Step::ExpectSameSet { .. } => "expect-same-set",
        Step::Let { persist: true, .. } => "set",
        Step::Let { .. } => "let",
        Step::ConstFrom { .. } => "const-from",
        Step::ReadFile { .. } => "read-file",
        Step::Glob { .. } => "glob",
        Step::Env { .. } => "env",
        Step::Secret { .. } => "secret",
        Step::Group { .. } => "group",
        Step::If { .. } => "if",
        Step::Each { .. } => "each",
        Step::Repeat { .. } => "repeat",
        Step::Matrix { .. } => "matrix",
        Step::Include { .. } => "include",
        Step::Print { .. } => "print",
        Step::Unimplemented { name, .. } => name,
    }
}

fn label_of(step: &Step) -> Option<&str> {
    match step {
        Step::Goto { label, .. }
        | Step::History { label, .. }
        | Step::WaitLoad { label, .. }
        | Step::Wait { label, .. }
        | Step::WaitNetworkIdle { label, .. }
        | Step::WaitAnimations { label, .. }
        | Step::WaitFonts { label, .. }
        | Step::WaitText { label, .. }
        | Step::WaitUrl { label, .. }
        | Step::RetryUntil { label, .. }
        | Step::PageRead { label, .. }
        | Step::ElementRead { label, .. }
        | Step::HtmlRead { label, .. }
        | Step::AttrRead { label, .. }
        | Step::ListRead { label, .. }
        | Step::Count { label, .. }
        | Step::StyleRead { label, .. }
        | Step::BoxRead { label, .. }
        | Step::OverflowRead { label, .. }
        | Step::HitTest { label, .. }
        | Step::ClsRead { label, .. }
        | Step::StabilityArm { label, .. }
        | Step::StabilityRead { label, .. }
        | Step::Axe { label, .. }
        | Step::Lighthouse { label, .. }
        | Step::Screenshot { label, .. }
        | Step::Pixels { label, .. }
        | Step::Eval { label, .. }
        | Step::Click { label, .. }
        | Step::Fill { label, .. }
        | Step::Press { label, .. }
        | Step::Target { label, .. }
        | Step::Blur { label, .. }
        | Step::Scroll { label, .. }
        | Step::Select { label, .. }
        | Step::Upload { label, .. }
        | Step::MousePath { label, .. }
        | Step::Wheel { label, .. }
        | Step::Mutate { label, .. }
        | Step::SetAttr { label, .. }
        | Step::RemoveAttr { label, .. }
        | Step::ExpectFocused { label, .. }
        | Step::InFrame { label, .. }
        | Step::Http { label, .. }
        | Step::Fetch { label, .. }
        | Step::Response { label, .. }
        | Step::Navigation { label, .. }
        | Step::NoRequest { label, .. }
        | Step::Download { label, .. }
        | Step::Popup { label, .. }
        | Step::StorageRead { label, .. }
        | Step::CookiesRead { label, .. }
        | Step::SetCookie { label, .. }
        | Step::LoadCookies { label, .. }
        | Step::ClearCookies { label, .. }
        | Step::ExtraHeaders { label, .. }
        | Step::Route { label, .. }
        | Step::Viewport { label, .. }
        | Step::Emulate { label, .. }
        | Step::Expect { label, .. }
        | Step::ExpectAllMatches { label, .. }
        | Step::ExpectFields { label, .. }
        | Step::ExpectOrdered { label, .. }
        | Step::ExpectSameSet { label, .. }
        | Step::ConstFrom { label, .. }
        | Step::ReadFile { label, .. }
        | Step::Glob { label, .. }
        | Step::Group { label, .. }
        | Step::Matrix { label, .. }
        | Step::Print { label, .. }
        | Step::ConsoleRead { label, .. }
        | Step::Secret { label, .. }
        | Step::Provider { label, .. } => label.as_deref(),
        _ => None,
    }
}

fn optional_of(step: &Step) -> bool {
    match step {
        Step::Goto { optional, .. }
        | Step::History { optional, .. }
        | Step::WaitLoad { optional, .. }
        | Step::Wait { optional, .. }
        | Step::WaitNetworkIdle { optional, .. }
        | Step::WaitAnimations { optional, .. }
        | Step::WaitFonts { optional, .. }
        | Step::WaitText { optional, .. }
        | Step::WaitUrl { optional, .. }
        | Step::PageRead { optional, .. }
        | Step::ElementRead { optional, .. }
        | Step::HtmlRead { optional, .. }
        | Step::AttrRead { optional, .. }
        | Step::ListRead { optional, .. }
        | Step::Count { optional, .. }
        | Step::StyleRead { optional, .. }
        | Step::BoxRead { optional, .. }
        | Step::OverflowRead { optional, .. }
        | Step::HitTest { optional, .. }
        | Step::ClsRead { optional, .. }
        | Step::StabilityRead { optional, .. }
        | Step::Axe { optional, .. }
        | Step::Lighthouse { optional, .. }
        | Step::Screenshot { optional, .. }
        | Step::Pixels { optional, .. }
        | Step::Eval { optional, .. }
        | Step::Click { optional, .. }
        | Step::Fill { optional, .. }
        | Step::Press { optional, .. }
        | Step::Target { optional, .. }
        | Step::Blur { optional, .. }
        | Step::Scroll { optional, .. }
        | Step::Select { optional, .. }
        | Step::Upload { optional, .. }
        | Step::MousePath { optional, .. }
        | Step::Wheel { optional, .. }
        | Step::Mutate { optional, .. }
        | Step::SetAttr { optional, .. }
        | Step::RemoveAttr { optional, .. }
        | Step::InFrame { optional, .. }
        | Step::Env { optional, .. }
        | Step::ConsoleRead { optional, .. }
        | Step::Http { optional, .. }
        | Step::Response { optional, .. }
        | Step::Navigation { optional, .. }
        | Step::Download { optional, .. }
        | Step::StorageRead { optional, .. }
        | Step::CookiesRead { optional, .. }
        | Step::Let { optional, .. }
        | Step::Provider { optional, .. } => *optional,
        _ => false,
    }
}

fn timeout_of(step: &Step) -> Option<u64> {
    match step {
        Step::Goto { timeout_ms, .. }
        | Step::History { timeout_ms, .. }
        | Step::WaitLoad { timeout_ms, .. }
        | Step::Wait { timeout_ms, .. }
        | Step::WaitNetworkIdle { timeout_ms, .. }
        | Step::WaitAnimations { timeout_ms, .. }
        | Step::WaitFonts { timeout_ms, .. }
        | Step::WaitText { timeout_ms, .. }
        | Step::WaitUrl { timeout_ms, .. }
        | Step::PageRead { timeout_ms, .. }
        | Step::ElementRead { timeout_ms, .. }
        | Step::HtmlRead { timeout_ms, .. }
        | Step::AttrRead { timeout_ms, .. }
        | Step::ListRead { timeout_ms, .. }
        | Step::Count { timeout_ms, .. }
        | Step::StyleRead { timeout_ms, .. }
        | Step::BoxRead { timeout_ms, .. }
        | Step::OverflowRead { timeout_ms, .. }
        | Step::HitTest { timeout_ms, .. }
        | Step::ClsRead { timeout_ms, .. }
        | Step::StabilityRead { timeout_ms, .. }
        | Step::Axe { timeout_ms, .. }
        | Step::Lighthouse { timeout_ms, .. }
        | Step::Screenshot { timeout_ms, .. }
        | Step::Pixels { timeout_ms, .. }
        | Step::Eval { timeout_ms, .. }
        | Step::Click { timeout_ms, .. }
        | Step::Fill { timeout_ms, .. }
        | Step::Press { timeout_ms, .. }
        | Step::Target { timeout_ms, .. }
        | Step::Blur { timeout_ms, .. }
        | Step::Scroll { timeout_ms, .. }
        | Step::Select { timeout_ms, .. }
        | Step::Upload { timeout_ms, .. }
        | Step::MousePath { timeout_ms, .. }
        | Step::Wheel { timeout_ms, .. }
        | Step::Mutate { timeout_ms, .. }
        | Step::SetAttr { timeout_ms, .. }
        | Step::RemoveAttr { timeout_ms, .. }
        | Step::InFrame { timeout_ms, .. }
        | Step::Http { timeout_ms, .. }
        | Step::Fetch { timeout_ms, .. }
        | Step::Response { timeout_ms, .. }
        | Step::Navigation { timeout_ms, .. }
        | Step::Download { timeout_ms, .. }
        | Step::Popup { timeout_ms, .. }
        | Step::StorageRead { timeout_ms, .. }
        | Step::CookiesRead { timeout_ms, .. }
        | Step::ConsoleRead { timeout_ms, .. }
        | Step::Secret { timeout_ms, .. }
        | Step::Provider { timeout_ms, .. } => *timeout_ms,
        _ => None,
    }
}

fn capture_of(step: &Step) -> Option<&str> {
    match step {
        Step::Goto { capture, .. }
        | Step::PageRead { capture, .. }
        | Step::ElementRead { capture, .. }
        | Step::HtmlRead { capture, .. }
        | Step::AttrRead { capture, .. }
        | Step::ListRead { capture, .. }
        | Step::Count { capture, .. }
        | Step::StyleRead { capture, .. }
        | Step::BoxRead { capture, .. }
        | Step::OverflowRead { capture, .. }
        | Step::HitTest { capture, .. }
        | Step::ClsRead { capture, .. }
        | Step::StabilityRead { capture, .. }
        | Step::Axe { capture, .. }
        | Step::Lighthouse { capture, .. }
        | Step::Screenshot { capture, .. }
        | Step::Pixels { capture, .. }
        | Step::Eval { capture, .. }
        | Step::Http { capture, .. }
        | Step::Response { capture, .. }
        | Step::Navigation { capture, .. }
        | Step::Download { capture, .. }
        | Step::StorageRead { capture, .. }
        | Step::CookiesRead { capture, .. }
        | Step::ConsoleRead { capture, .. }
        | Step::Provider { capture, .. } => capture.as_deref(),
        Step::Fetch { into, .. } => Some(into.as_str()),
        _ => None,
    }
}

/// What takes the run's secrets out of a text; one it can't vouch for
/// goes whole.
fn redaction(secrets: &SecretVault) -> webprobe_driver::transport::Redact {
    let vault = secrets.clone();
    std::sync::Arc::new(move |text: &mut String| {
        if vault.redact(text).is_err() {
            text.clear();
        }
    })
}

/// What an answer says of itself: its address is a part of it, and as
/// secret.
fn answered(info: &Info, status: impl std::fmt::Display, url: &str) -> String {
    if info.secret {
        format!(
            "{status} «secret:{}»",
            info.capture.as_deref().unwrap_or(&info.name)
        )
    } else {
        format!("{status} {url}")
    }
}

/// Why a secret value is refused before it binds: fewer bytes than the
/// floor. The message names the length, never the value.
fn below_floor(name: &str, value: &Val) -> Option<String> {
    let bytes = value.render().len();
    (bytes < SECRET_FLOOR).then(|| {
        format!("secret `{name}` holds {bytes} bytes; a secret needs at least {SECRET_FLOOR}")
    })
}

fn secret_of(step: &Step) -> bool {
    match step {
        Step::Goto { secret, .. }
        | Step::PageRead { secret, .. }
        | Step::ElementRead { secret, .. }
        | Step::HtmlRead { secret, .. }
        | Step::AttrRead { secret, .. }
        | Step::ListRead { secret, .. }
        | Step::Count { secret, .. }
        | Step::StyleRead { secret, .. }
        | Step::BoxRead { secret, .. }
        | Step::OverflowRead { secret, .. }
        | Step::HitTest { secret, .. }
        | Step::ClsRead { secret, .. }
        | Step::StabilityRead { secret, .. }
        | Step::Axe { secret, .. }
        | Step::Lighthouse { secret, .. }
        | Step::Screenshot { secret, .. }
        | Step::Pixels { secret, .. }
        | Step::Eval { secret, .. }
        | Step::Http { secret, .. }
        | Step::Response { secret, .. }
        | Step::Navigation { secret, .. }
        | Step::Download { secret, .. }
        | Step::StorageRead { secret, .. }
        | Step::CookiesRead { secret, .. }
        | Step::ConsoleRead { secret, .. }
        | Step::Provider { secret, .. }
        | Step::Let { secret, .. } => *secret,
        // A `secret` step binds nothing that is not a secret.
        Step::Secret { .. } => true,
        _ => false,
    }
}

fn show_of(step: &Step) -> SchemaShow {
    match step {
        Step::PageRead { show, .. }
        | Step::ElementRead { show, .. }
        | Step::HtmlRead { show, .. }
        | Step::AttrRead { show, .. }
        | Step::ListRead { show, .. }
        | Step::Count { show, .. }
        | Step::StyleRead { show, .. }
        | Step::BoxRead { show, .. }
        | Step::OverflowRead { show, .. }
        | Step::HitTest { show, .. }
        | Step::ClsRead { show, .. }
        | Step::StabilityRead { show, .. }
        | Step::Axe { show, .. }
        | Step::Lighthouse { show, .. }
        | Step::Screenshot { show, .. }
        | Step::Pixels { show, .. }
        | Step::Eval { show, .. }
        | Step::Http { show, .. }
        | Step::Response { show, .. }
        | Step::Navigation { show, .. }
        | Step::Download { show, .. }
        | Step::StorageRead { show, .. }
        | Step::CookiesRead { show, .. }
        | Step::ConsoleRead { show, .. }
        | Step::Provider { show, .. } => *show,
        _ => SchemaShow::None,
    }
}

fn show_report(show: SchemaShow) -> Show {
    match show {
        SchemaShow::Value => Show::Value,
        SchemaShow::Json => Show::Json,
        SchemaShow::Table => Show::Table,
        SchemaShow::Path => Show::Path,
        _ => Show::None,
    }
}

/// One jar cookie as a captured record's fields, in a stable order.
fn cookie_row(cookie: &webprobe_driver::CookieRecord) -> Vec<(String, String)> {
    vec![
        ("name".to_owned(), cookie.name.clone()),
        ("value".to_owned(), cookie.value.clone()),
        ("domain".to_owned(), cookie.domain.clone()),
        ("path".to_owned(), cookie.path.clone()),
        ("secure".to_owned(), cookie.secure.to_string()),
        ("http-only".to_owned(), cookie.http_only.to_string()),
        ("same-site".to_owned(), cookie.same_site.clone()),
    ]
}

/// One captured list row: the record of its fields, in their order.
fn list_row(wanted: &[webprobe_driver::ListField], cells: Vec<Option<String>>) -> Row {
    if wanted.is_empty() {
        return Row::Item(Scalar::Null);
    }
    Row::Record(
        wanted
            .iter()
            .zip(cells)
            .map(|(field, cell)| (field.name.clone(), cell.unwrap_or_default()))
            .collect(),
    )
}

/// A length as a document compares it: whole when it is whole, else the
/// shortest exact decimal.
fn number(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

/// A namespace (an `http` answer, or its `headers`) as the one record
/// `expect-fields` judges: the fields that are values, not those that nest.
fn namespace_record(fields: &BTreeMap<String, Val>) -> Row {
    let values = fields.iter().filter_map(|(name, value)| match value {
        Val::Scalar(scalar) => Some((name.clone(), scalar.render())),
        _ => None,
    });
    Row::Record(values.collect())
}

/// Refuse a check over the items of a list that hold nothing: a `list`
/// without a `field` only counts, and nothing equals nothing.
fn hollow(rows: &[Row], check: &str) -> Result<(), (Code, String)> {
    let nothing = |row: &Row| matches!(row, Row::Item(Scalar::Null));
    if rows.is_empty() || !rows.iter().all(nothing) {
        return Ok(());
    }
    Err((
        Code::OperandInvalid,
        format!(
            "the items of the list hold nothing for `{check}` to compare; a `list` needs a \
             `field` that says what to read of each"
        ),
    ))
}

/// A single-match read binds its one row; `all` binds the list.
fn one_or_all(rows: Vec<Row>, all: bool) -> Val {
    if all {
        Val::List(rows)
    } else {
        rows.into_iter()
            .next()
            .map(Val::Row)
            .unwrap_or(Val::Scalar(Scalar::Null))
    }
}

/// The most a guard says of one kind at one step boundary: a page that
/// logs in a loop would fill the output with a line each.
const GUARD_LINES: usize = 50;

/// How often each guard fired at one step boundary.
#[derive(Default)]
pub(crate) struct Flood(Vec<(&'static str, Status, usize)>);

impl Flood {
    /// Count one more, and say whether it is past what is told.
    pub(crate) fn past(&mut self, kind: &'static str, status: Status) -> bool {
        let at = self.0.iter().position(|held| held.0 == kind);
        let at = at.unwrap_or_else(|| {
            self.0.push((kind, status, 0));
            self.0.len() - 1
        });
        self.0[at].2 += 1;
        self.0[at].2 > GUARD_LINES
    }

    /// The kinds told in part, each with the words for the rest.
    pub(crate) fn rest(&self) -> impl Iterator<Item = (&'static str, Status, String)> {
        self.0
            .iter()
            .filter(|held| held.2 > GUARD_LINES)
            .map(|(kind, status, count)| {
                let more = count - GUARD_LINES;
                (
                    *kind,
                    *status,
                    format!("{kind}: and {more} more at this step"),
                )
            })
    }
}

/// A step error's named code, or `None` for an infrastructure failure.
/// The unsupported locator and wait forms are refusals: no executor
/// exists for them, and an `optional` may not absorb that.
fn step_error(error: &PageError) -> Option<(Code, String)> {
    let message = error.to_string();
    let code = match error {
        PageError::LocatorZero(_)
        | PageError::NotAFrame(_)
        | PageError::FrameElsewhere(_)
        | PageError::FrameAbroad(_, _) => Code::LocatorZero,
        PageError::LocatorAmbiguous(_, _) => Code::LocatorAmbiguous,
        PageError::LocatorOrdinalRange(_, _, _) => Code::LocatorOrdinalRange,
        PageError::LocatorAxScope(_, _) => Code::LocatorAxScope,
        PageError::LocatorDomScope(_, _) => Code::LocatorDomScope,
        PageError::AttrAbsent(_, _) => Code::AttrAbsent,
        PageError::FieldAbsent(_, _) => Code::FieldAbsent,
        PageError::ValueAbsent(_) => Code::ValueAbsent,
        PageError::StylePropUnknown(_, _) => Code::StylePropUnknown,
        PageError::HitTestEmpty(_, _)
        | PageError::NotLaidOut(_)
        | PageError::OutsideWindow(_, _, _) => Code::HitTestEmpty,
        PageError::ScreenshotFailed(_) => Code::ScreenshotFailed,
        PageError::PageThrew(why) | PageError::Backend(webprobe_driver::Error::Protocol(why))
            if let Some(frame) = webprobe_driver::frame_gone(why) =>
        {
            return Some((
                Code::LocatorZero,
                format!(
                    "the frame {frame:?} the block entered is gone, or shows another document by \
                     now: a new `in-frame` enters what is there"
                ),
            ));
        }
        PageError::PageGone(_) => Code::PageGone,
        // What the page makes of itself is too large for a picture.
        PageError::Backend(webprobe_driver::Error::Protocol(why))
            if why.starts_with("Page.captureScreenshot") =>
        {
            Code::ScreenshotFailed
        }
        PageError::EvalFailed(_) | PageError::PageThrew(_) => Code::EvalFailed,
        PageError::EvalLayoutRead(api) => {
            return Some((
                Code::TripwireLayoutRead,
                format!(
                    "the eval read layout through {api}, which the light class has not; the \
                     step refuses rather than answer a number no layout engine produced"
                ),
            ));
        }
        PageError::NavigationFailed(_) => Code::NavigationFailed,
        PageError::HostRefused(_) | PageError::AttachRefused(_) => Code::HostRefused,
        PageError::NoEffect(_) => Code::ActionNoEffect,
        PageError::Unusable(_) => Code::OperandInvalid,
        PageError::TimedOut(_, _)
        | PageError::Silent(_)
        | PageError::Busy(_)
        | PageError::FontFailed(_) => Code::StepTimeout,
        PageError::StabilityTruncated(_) => Code::StabilityTruncated,
        PageError::AxeTruncated(_) => Code::AxeTruncated,
        PageError::Backend(webprobe_driver::Error::Selector(_)) => Code::OperandInvalid,
        PageError::Backend(_) => return None,
        PageError::KeyUnknown(chord) => {
            return Some((
                Code::KeyUnsupported,
                format!(
                    "the chord {chord:?} names no dispatchable key; `press` takes one key per \
                     argument"
                ),
            ));
        }
        PageError::CapabilityRefused(capability) => {
            return Some((
                Code::DriverCapabilityRefused,
                format!(
                    "the driver refused the step: {capability} is not declared by this browser's identity"
                ),
            ));
        }
        PageError::CookieUnmatched(_, _) => Code::CookieUnmatched,
        PageError::CookieWriteFailed(_) => Code::CookieWriteFailed,
        PageError::ProcessOptionsFrozen(_) => Code::ProcessOptionsFrozen,
        PageError::ContextOptionsDiffer(_) => Code::ContextOptionsDiffer,
        PageError::ResponseUnmatched(..) => Code::ResponseUnmatched,
        PageError::DownloadFailed(_) => Code::DownloadFailed,
        PageError::SourceUnavailable(_) => Code::SourceUnavailable,
        PageError::LocatorUnparseable(locator) => {
            return Some((
                Code::LocatorUnparseable,
                format!("the interpolated locator {locator:?} does not follow the locator grammar"),
            ));
        }
        PageError::LocatorUnsupported(kind) => {
            return Some((
                Code::DriverUnavailable,
                format!("the {kind} locator kind is outside the css=/testid= floor"),
            ));
        }
        PageError::WaitUnsupported(form) => {
            return Some((
                Code::DriverUnavailable,
                format!("the {form} wait form has no verified event yet"),
            ));
        }
        _ => return None,
    };
    Some((code, message))
}

fn backend_failure(error: PageError) -> Failure {
    match error {
        PageError::Backend(error) => {
            let hint = match &error {
                webprobe_driver::Error::Protocol(why)
                    if why.contains("No target with given id")
                        || why.contains("Session with given id not found") =>
                {
                    Some("the tab the run worked in is gone: something else closed it")
                }
                webprobe_driver::Error::CallDeadline(_) => Some(
                    "the browser itself hangs, or a script of the page that never ends holds it",
                ),
                webprobe_driver::Error::Protocol(why)
                    if [
                        "ode with given id",
                        "UnknownNode",
                        "Execution context was destroyed",
                        "Inspected target navigated or closed",
                        "Cannot find context with specified id",
                    ]
                    .iter()
                    .any(|gone| why.contains(gone)) =>
                {
                    Some(
                        "the page was replaced while the step worked on it: wait for what the \
                         last page shows before this step",
                    )
                }
                _ => None,
            };
            let mut failure = crate::launch::driver_failure(error);
            if let Some(hint) = hint {
                failure.message = format!("{} ({hint})", failure.message);
            }
            failure
        }
        other => Failure::infra(format!("driver: {other}")),
    }
}

/// The whole `${name}` reference a string is, or none.
fn whole_reference(text: &str) -> Option<&str> {
    let body = text.strip_prefix("${")?.strip_suffix('}')?;
    let valid = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    valid(body).then_some(body)
}

/// The field names a path spells, `.name` and `["name"]` alike, up to
/// the first index or the first name only the run knows.
fn named_segments(path: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = path;
    while !rest.is_empty() {
        let (name, next) = if let Some(after) = rest.strip_prefix('.') {
            after.split_at(after.find(['.', '[']).unwrap_or(after.len()))
        } else if let Some(quoted) = rest.strip_prefix('[').and_then(webprobe_plan::quoted_field) {
            quoted
        } else {
            break;
        };
        if name.contains("${") {
            break;
        }
        names.push(name);
        rest = next;
    }
    names
}

/// The path after a reference's head name: empty for a whole one.
fn reference_path(text: &str) -> &str {
    let body = text
        .strip_prefix("${")
        .and_then(|body| body.strip_suffix('}'));
    body.map_or("", |body| {
        let end = body.find(['.', '[']).unwrap_or(body.len());
        &body[end..]
    })
}

/// Resolve one navigation URL against the header's `base`. The
/// references inside both have already resolved.
fn resolve_url(base: Option<&str>, template: &str) -> Result<String, (Code, String)> {
    let begins = |scheme: &str| {
        let head = template.get(..scheme.len());
        head.is_some_and(|head| head.eq_ignore_ascii_case(scheme))
    };
    if ["http://", "https://", "about:", "data:"]
        .into_iter()
        .any(begins)
    {
        return Ok(template.to_owned());
    }
    // A whole address of another kind is no path beneath the base.
    let scheme = template.split_once("://").map(|(scheme, _)| scheme);
    let named = scheme.is_some_and(|scheme| {
        scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    });
    if named
        || ["javascript:", "view-source:", "blob:", "file:"]
            .into_iter()
            .any(begins)
    {
        let why = "no address a probe opens: write one of `http`, `https`, `data:` or `about:`";
        return Err((Code::OperandInvalid, format!("{template:?} is {why}")));
    }
    let base = base.ok_or_else(|| {
        let why = "is relative and no `base` is declared: write the whole address";
        (Code::UnsetVariable, format!("{template:?} {why}"))
    })?;
    // `//host/path` names its own host, and takes the base's scheme alone.
    if template.starts_with("//")
        && let Some((scheme, _)) = base.split_once("//")
    {
        return Ok(format!("{scheme}{template}"));
    }
    Ok(format!(
        "{}/{}",
        base.trim_end_matches('/'),
        template.trim_start_matches('/')
    ))
}

/// Whether a page at `landed` stands on another document than the
/// `asked` address: by host and path, as an engine spells an address its
/// own way. One no parser here reads says nothing.
fn other_document(asked: &str, landed: &str) -> bool {
    let place = |address: &str| {
        let uri: ureq::http::Uri = address.split('#').next()?.parse().ok()?;
        let host = uri.host()?.to_ascii_lowercase();
        let port = uri.port_u16().unwrap_or(match uri.scheme_str()? {
            "https" => 443,
            _ => 80,
        });
        Some((host, port, uri.path().to_owned()))
    };
    match (place(asked), place(landed)) {
        // A path with a dot segment or a sign to escape is spelled anew.
        (Some(asked), Some(landed)) => {
            asked != landed
                && asked.2.is_ascii()
                && !asked
                    .2
                    .contains(['%', '\\', '"', '<', '>', '{', '}', '|', '^', '`'])
                && !asked.2.contains("/.")
        }
        _ => false,
    }
}

/// Elapsed milliseconds, rounded up to at least one: a step that ran
/// never records the suspect zero, however fast it was.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .div_ceil(1000)
        .max(1)
}

fn started_ms() -> u64 {
    webprobe_lease::now_ms().unwrap_or_default()
}

/// One judged comparison over resolved operands: the scalar operators
/// take two scalars, the closed list modes take a list-typed actual,
/// and every refusal is named.
fn compare_vals(
    actual: &Val,
    op: Op,
    expected: &Val,
    tol: Option<&str>,
) -> Result<bool, (Code, String)> {
    match op {
        Op::CountEq => {
            let Val::List(rows) = actual else {
                return Err((
                    Code::ListOperandRequired,
                    "`count-eq` judges a list-typed actual operand".to_owned(),
                ));
            };
            let count = match expected {
                Val::Scalar(scalar) => scalar.render().parse::<u64>(),
                _ => {
                    return Err((
                        Code::CountExpectedInvalid,
                        "`count-eq` counts against one nonnegative integer".to_owned(),
                    ));
                }
            };
            count.map_or_else(
                |_| {
                    Err((
                        Code::CountExpectedInvalid,
                        format!(
                            "`count-eq` counts against one nonnegative integer, not {:?}",
                            expected.render()
                        ),
                    ))
                },
                |want| Ok(rows.len() == want as usize),
            )
        }
        Op::ContainsAny => {
            let Val::List(rows) = actual else {
                return Err((
                    Code::ListOperandRequired,
                    "`contains-any` judges a list-typed actual operand".to_owned(),
                ));
            };
            // Equality is per `eq`'s scalar semantics; a record equals no
            // scalar, so a list of them would match nothing, unsaid.
            hollow(rows, "contains-any")?;
            let lists = match expected {
                Val::List(wanted) => [rows.as_slice(), wanted.as_slice()],
                _ => [rows.as_slice(), &[]],
            };
            if lists
                .concat()
                .iter()
                .any(|row| matches!(row, Row::Record(_)))
            {
                return Err((
                    Code::ListCompareMode,
                    "the list holds records, which `contains-any` cannot compare; judge one of \
                     their fields in an `each`, or read the values alone (`html … all=#true`)"
                        .to_owned(),
                ));
            }
            fn items(rows: &[Row]) -> Vec<&Scalar> {
                rows.iter()
                    .filter_map(|row| match row {
                        Row::Item(scalar) => Some(scalar),
                        Row::Record(_) => None,
                    })
                    .collect()
            }
            let candidates: Vec<&Scalar> = match expected {
                Val::Scalar(one) => vec![one],
                Val::List(expected) => items(expected),
                _ => {
                    return Err((
                        Code::ListCompareMode,
                        "`contains-any` compares against a scalar or a list".to_owned(),
                    ));
                }
            };
            Ok(items(rows).iter().any(|item| {
                candidates
                    .iter()
                    .any(|want| compare(item, Op::Eq, want, None).unwrap_or(false))
            }))
        }
        _ => match (actual, expected) {
            (Val::Scalar(left), Val::Scalar(right)) => {
                compare(left, op, right, tol).map_err(|why| (comparison_code(&why), why))
            }
            (Val::Row(Row::Record(_)), Val::Scalar(_)) => Err((
                Code::ListCompareMode,
                "the actual operand is a record; compare one of its fields, or the whole record \
                 under `expect-fields`"
                    .to_owned(),
            )),
            (Val::List(_), Val::Scalar(_)) => Err((
                Code::ListCompareMode,
                "the actual operand is a list; a list compares under `count-eq` and `contains-any`"
                    .to_owned(),
            )),
            (_, Val::Scalar(_)) => Err((
                Code::ListCompareMode,
                "the actual operand is not a scalar".to_owned(),
            )),
            _ => Err((
                Code::ListCompareMode,
                "the expected operand is not a scalar; a list compares under `count-eq` and \
                 `contains-any`"
                    .to_owned(),
            )),
        },
    }
}

/// What [`compare`] says of the operand that is no number, which it
/// cannot name: only the walk knows whether a value is a secret's.
const NO_FIRST: &str = "the first value is none";
const NO_SECOND: &str = "the second value is none";

/// What a picture does not show: the browser draws no frame of another
/// origin that lies outside the window.
fn blank_in(frames: &[String]) -> String {
    const NAMED: usize = 3;
    if frames.is_empty() {
        return String::new();
    }
    let more = frames.len().saturating_sub(NAMED);
    let more = (more > 0).then(|| format!(" and {more} more"));
    format!(
        "; blank in it, since outside the window: {}{}",
        frames[..frames.len().min(NAMED)].join(", "),
        more.unwrap_or_default()
    )
}

/// The part of an area that lies right of a page's left edge, and how much
/// lies left of it: there chromium shows the window's corner in its place.
fn within_page(shot: Shot) -> (Shot, f64) {
    match shot {
        Shot::Rect(x, y, width, height) if x < 0.0 && x + width > 0.0 => {
            (Shot::Rect(0.0, y, x + width, height), -x)
        }
        shot => (shot, 0.0),
    }
}

/// The ways of elements that each look found elsewhere: around every place
/// each stood at, and as far again as it moved, since the picture may be
/// older or newer than a look. A look holds each locator's elements: where
/// one's number changed, which is which is not known, and they have one way
/// together.
fn ways(seen: &[Vec<Vec<PageBox>>]) -> Vec<PageBox> {
    let locators = seen.iter().map(Vec::len).max().unwrap_or(0);
    (0..locators)
        .flat_map(|at| {
            let looks: Vec<Vec<PageBox>> = seen
                .iter()
                .map(|look| look.get(at).cloned().unwrap_or_default())
                .collect();
            if looks.iter().all(|look| look.len() == looks[0].len()) {
                return way(&looks);
            }
            let around: Vec<Vec<PageBox>> = looks
                .iter()
                .filter(|look| !look.is_empty())
                .map(|look| vec![around(look)])
                .collect();
            way(&around)
        })
        .collect()
}

/// The way of each element, the looks holding as many each.
fn way(looks: &[Vec<PageBox>]) -> Vec<PageBox> {
    (0..looks.first().map_or(0, Vec::len))
        .map(|at| {
            let places: Vec<PageBox> = looks.iter().map(|look| look[at]).collect();
            let (x, y, width, height) = around(&places);
            let far = |of: fn(&PageBox) -> f64| {
                let steps = places
                    .windows(2)
                    .map(|two| (of(&two[1]) - of(&two[0])).abs());
                steps.fold(0.0, f64::max)
            };
            let (dx, dy) = (far(|b| b.0), far(|b| b.1));
            (x - dx, y - dy, width + 2.0 * dx, height + 2.0 * dy)
        })
        .collect()
}

/// The smallest box around several.
fn around(boxes: &[(f64, f64, f64, f64)]) -> (f64, f64, f64, f64) {
    let least =
        |of: fn(&(f64, f64, f64, f64)) -> f64| boxes.iter().map(of).fold(f64::MAX, f64::min);
    let most = |of: fn(&(f64, f64, f64, f64)) -> f64| boxes.iter().map(of).fold(f64::MIN, f64::max);
    let (x, y) = (least(|b| b.0), least(|b| b.1));
    (x, y, most(|b| b.0 + b.2) - x, most(|b| b.1 + b.3) - y)
}

/// A value as a message quotes it. A long one is told by its length: a
/// cut could leave a part of a secret, which no longer reads as one.
fn brief(text: &str) -> String {
    match text.chars().count() {
        0..=120 => format!("{text:?}"),
        long => format!("a text of {long} characters"),
    }
}

/// One comparison, numeric when both operands parse as numbers.
fn compare(actual: &Scalar, op: Op, expected: &Scalar, tol: Option<&str>) -> Result<bool, String> {
    // Two whole numbers are compared digit by digit: past 2^53 a float
    // holds several of them as one, and an id is often that long.
    let whole = match (actual, expected) {
        (Scalar::Str(left), Scalar::Str(right)) => whole_order(left, right),
        _ => None,
    };
    if let Some(order) = whole {
        match op {
            Op::Eq => return Ok(order.is_eq()),
            Op::Ne => return Ok(order.is_ne()),
            Op::Lt => return Ok(order.is_lt()),
            Op::Le => return Ok(order.is_le()),
            Op::Gt => return Ok(order.is_gt()),
            Op::Ge => return Ok(order.is_ge()),
            _ => {}
        }
    }
    let numeric = |spelling: &str| -> Result<(f64, f64), String> {
        match (actual.numeric(), expected.numeric()) {
            // Past what a float holds two exponents are one infinity.
            (Some(left), Some(right)) if left.is_infinite() && left == right => Err(format!(
                "`{spelling}` cannot tell two numbers this large apart"
            )),
            (Some(left), Some(right)) => Ok((left, right)),
            (left, right) => Err(format!(
                "`{spelling}` compares two numbers, and {}",
                match (left, right) {
                    (None, None) => "neither value is one",
                    (None, _) => NO_FIRST,
                    _ => NO_SECOND,
                }
            )),
        }
    };
    Ok(match op {
        Op::Eq => match numeric("") {
            Ok((left, right)) => left == right,
            _ => actual.render() == expected.render(),
        },
        Op::Ne => !compare(actual, Op::Eq, expected, tol)?,
        Op::Lt => {
            let (left, right) = numeric("lt")?;
            left < right
        }
        Op::Le => {
            let (left, right) = numeric("le")?;
            left <= right
        }
        Op::Gt => {
            let (left, right) = numeric("gt")?;
            left > right
        }
        Op::Ge => {
            let (left, right) = numeric("ge")?;
            left >= right
        }
        Op::Approx => {
            let (left, right) = numeric("approx")?;
            let tol = tol
                .and_then(|tol| tol.parse::<f64>().ok())
                .ok_or_else(|| "`approx` needs a numeric `tol=`".to_owned())?;
            (left - right).abs() <= tol
        }
        Op::Contains => actual.render().contains(&expected.render()),
        Op::NotContains => !actual.render().contains(&expected.render()),
        Op::StartsWith => actual.render().starts_with(&expected.render()),
        Op::EndsWith => actual.render().ends_with(&expected.render()),
        Op::Matches => regex_matches(&actual.render(), &expected.render())?,
        Op::NotMatches => !regex_matches(&actual.render(), &expected.render())?,
        Op::In => {
            return Err(
                "`in` is not admitted; a list compares under `count-eq` and `contains-any`"
                    .to_owned(),
            );
        }
        Op::CountEq => return Err("`count-eq` judges a list-typed actual operand".to_owned()),
        Op::ContainsAny => {
            return Err("`contains-any` judges a list-typed actual operand".to_owned());
        }
    })
}

/// A body read as JSON, past the byte order mark some servers put first.
fn json_body(body: &str) -> Option<serde_json::Value> {
    serde_json::from_str(body.strip_prefix('\u{feff}').unwrap_or(body)).ok()
}

/// The number `text` spells; `inf` and `nan` are words. One past what a
/// float holds is infinite, which orders it right beside any other.
fn number_of(text: &str) -> Option<f64> {
    text.parse()
        .ok()
        .filter(|_| text.bytes().any(|byte| byte.is_ascii_digit()))
}

/// The order of two whole numbers of any length, or `None` when either
/// text is another thing.
fn whole_order(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let digits = |text: &str| -> Option<(bool, String)> {
        let (minus, digits) = match text.strip_prefix('-') {
            Some(digits) => (true, digits),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let digits = digits.trim_start_matches('0').to_owned();
        Some((minus && !digits.is_empty(), digits))
    };
    let ((left_minus, left), (right_minus, right)) = (digits(left)?, digits(right)?);
    let size = left.len().cmp(&right.len()).then_with(|| left.cmp(&right));
    Some(match (left_minus, right_minus) {
        (false, false) => size,
        (true, true) => size.reverse(),
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
    })
}

fn regex_matches(text: &str, pattern: &str) -> Result<bool, String> {
    regex::Regex::new(pattern).map_or_else(
        |error| Err(pattern_failure(pattern, &error)),
        |regex| Ok(regex.is_match(text)),
    )
}

/// Where a pattern's text reads "does not compile", which
/// [`comparison_code`] tells it by.
const PATTERN_DOES_NOT_COMPILE: &str = " does not compile: ";

/// What a pattern known only at run time says when it does not
/// compile: the vet refusal `pattern-invalid` for a literal one, the
/// report code of the same name for an interpolated one.
fn pattern_failure(pattern: &str, error: &regex::Error) -> String {
    format!("the pattern {pattern:?}{PATTERN_DOES_NOT_COMPILE}{error}")
}

/// The report code a failed comparison ends its step with: a pattern
/// that does not compile is `pattern-invalid`, every other failure
/// (text where a number is needed) `operand-invalid`.
fn comparison_code(why: &str) -> Code {
    if why.starts_with("the pattern ") && why.contains(PATTERN_DOES_NOT_COMPILE) {
        Code::PatternInvalid
    } else {
        Code::OperandInvalid
    }
}

/// The value a host read bound, as the interpreter holds it.
fn host_value(value: &webprobe_vet::host::HostValue) -> Val {
    use webprobe_vet::host::HostValue;
    let items = |items: &[String]| {
        Val::List(
            items
                .iter()
                .map(|item| Row::Item(Scalar::Str(item.clone())))
                .collect(),
        )
    };
    match value {
        HostValue::Text(text) => Val::Scalar(Scalar::Str(text.clone())),
        HostValue::Lines(lines) => items(lines),
        HostValue::Json(json) => json_value(json),
        HostValue::Paths(paths) => items(paths),
    }
}

/// One json value as a bound value.
fn json_value(value: &serde_json::Value) -> Val {
    match value {
        serde_json::Value::Null => Val::Scalar(Scalar::Null),
        serde_json::Value::Bool(flag) => Val::Scalar(Scalar::Bool(*flag)),
        serde_json::Value::Number(spelled) => Val::Scalar(Scalar::Str(spelled.to_string())),
        serde_json::Value::String(text) => Val::Scalar(Scalar::Str(text.clone())),
        serde_json::Value::Array(items) => Val::List(
            items
                .iter()
                .map(|item| match json_value(item) {
                    Val::Scalar(scalar) => Row::Item(scalar),
                    Val::Row(row) => row,
                    // An object is a record, so `each` addresses its
                    // fields (`${icon.src}`); a nested value is its text.
                    Val::Namespace(fields) => Row::Record(
                        fields
                            .into_iter()
                            .map(|(name, value)| (name, value.render()))
                            .collect(),
                    ),
                    other => Row::Item(Scalar::Str(other.render())),
                })
                .collect(),
        ),
        serde_json::Value::Object(fields) => Val::Namespace(
            fields
                .iter()
                .map(|(name, item)| (name.clone(), json_value(item)))
                .collect(),
        ),
    }
}

/// One default a `param` declares, as the run binds it.
fn literal(value: &KdlValue) -> String {
    match value {
        KdlValue::String(text) => text.clone(),
        KdlValue::Number(spelled) => webprobe_plan::plain_number(spelled),
        KdlValue::Bool(flag) => flag.to_string(),
        KdlValue::Null => "null".to_owned(),
        _ => String::new(),
    }
}

/// The items of `of` that `other` has no counterpart for, each item
/// counted as often as it is there.
fn unmatched<'a>(of: &'a [String], other: &[String]) -> Vec<&'a String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in other {
        *counts.entry(item).or_default() += 1;
    }
    of.iter()
        .filter(|item| match counts.get_mut(item.as_str()) {
            Some(left) if *left > 0 => {
                *left -= 1;
                false
            }
            _ => true,
        })
        .collect()
}

/// Where the items first break their order, numeric when every item is a
/// number, else by their text: the index of the pair's first.
fn disorder(items: &[String], asc: bool, strict: bool) -> Option<usize> {
    enum Key<'a> {
        Num(f64, &'a str),
        Text(&'a str),
    }
    let numbers: Option<Vec<Key>> = items
        .iter()
        .map(|item| Some(Key::Num(number_of(item)?, item)))
        .collect();
    let keys = numbers.unwrap_or_else(|| items.iter().map(|item| Key::Text(item)).collect());
    keys.windows(2)
        .position(|pair| !match (&pair[0], &pair[1]) {
            (Key::Num(left, left_text), Key::Num(right, right_text)) => {
                let order = whole_order(left_text, right_text).or_else(|| left.partial_cmp(right));
                order.is_some_and(|order| {
                    let wanted = if asc { order.is_lt() } else { order.is_gt() };
                    wanted || (!strict && order.is_eq())
                })
            }
            (Key::Text(left), Key::Text(right)) => {
                if asc {
                    left < right || (!strict && left == right)
                } else {
                    left > right || (!strict && left == right)
                }
            }
            _ => false,
        })
}

fn op_spelling(op: Op) -> &'static str {
    match op {
        Op::Eq => "eq",
        Op::Ne => "ne",
        Op::Lt => "lt",
        Op::Le => "le",
        Op::Gt => "gt",
        Op::Ge => "ge",
        Op::Approx => "approx",
        Op::Contains => "contains",
        Op::NotContains => "not-contains",
        Op::StartsWith => "starts-with",
        Op::EndsWith => "ends-with",
        Op::Matches => "matches",
        Op::NotMatches => "not-matches",
        Op::In => "in",
        Op::CountEq => "count-eq",
        Op::ContainsAny => "contains-any",
    }
}

/// The element state's spelling, as the wait's observation names it.
fn state_word(state: ElementState) -> &'static str {
    match state {
        ElementState::Visible => "visible",
        ElementState::Hidden => "hidden",
        ElementState::Attached => "attached",
        ElementState::Detached => "detached",
        ElementState::Enabled => "enabled",
        ElementState::Disabled => "disabled",
        ElementState::Focused => "focused",
        ElementState::NotFocused => "not-focused",
        ElementState::Stable => "stable",
    }
}

/// The `allow-hosts` refusals since the last drain: each document request
/// it failed (a navigation, a redirect hop, a frame) is a FAIL naming where
/// it went; the other requests it failed are one warn line with their count
/// and the first of them.
pub(crate) fn host_refusals(driver: &mut dyn BrowserDriver) -> Vec<(&'static str, Status, String)> {
    let (refused, more) = driver.take_host_refusals();
    if refused.is_empty() && more == 0 {
        return Vec::new();
    }
    let hosts = driver.host_guard().is_none_or(|guard| guard.keeps_hosts());
    let (name, what) = if hosts {
        ("allow-hosts", "a host the document does not allow")
    } else {
        ("attach", "the attached browser's debugging port")
    };
    let (documents, others): (Vec<_>, Vec<_>) =
        refused.into_iter().partition(|refusal| refusal.document);
    let mut said: Vec<_> = documents
        .iter()
        .map(|refusal| {
            let to = &refusal.origin;
            let observed = format!("{name}: refused a document request to {to}, {what}");
            (name, Status::Fail, observed)
        })
        .collect();
    let count = others.len() + more;
    if count > 0 {
        let first = others.first().map_or_else(String::new, |refusal| {
            format!(", the first to {}", refusal.origin)
        });
        let to = if hosts {
            "hosts the document does not allow"
        } else {
            what
        };
        let observed = format!("{name}: refused {count} other request(s) to {to}{first}");
        said.push((name, Status::Warn, observed));
    }
    said
}

/// Why a wait for a match can never hold: its pattern does not compile.
fn broken_pattern(op: Op, pattern: &str) -> Option<String> {
    let error = matches!(op, Op::Matches | Op::NotMatches)
        .then(|| regex::Regex::new(pattern).err())
        .flatten()?;
    Some(pattern_failure(pattern, &error))
}

/// Why no picture came of a page that never stood still.
fn went_on() -> PageError {
    PageError::PageGone(
        "the page went to another document each time its picture was taken, so there is none; \
         wait for the page it ends at first (`wait-url`)"
            .to_owned(),
    )
}

/// Whom a request asks, for the external guard: the origin of its address,
/// or the address where it has none. What the page holds itself (`data:`, and
/// a `blob:` that a document or worker without an origin made) is asked of no
/// one, any other `blob:` of the origin that made it, and a socket belongs to
/// the origin of the pages its host serves.
fn asked_of(url: &str) -> Option<String> {
    if url.starts_with("data:") || url.starts_with("blob:null/") {
        return None;
    }
    let of = url.strip_prefix("blob:").unwrap_or(url);
    let of = match of.split_once("://") {
        Some(("ws", rest)) => format!("http://{rest}"),
        Some(("wss", rest)) => format!("https://{rest}"),
        _ => of.to_owned(),
    };
    Some(origin_of(&of).unwrap_or_else(|| url.to_owned()))
}

/// One URL's origin (`scheme://authority`). `None` names no origin the
/// guard could whitelist, so the external guard counts the URL itself
/// as a leak — never a silent allowance.
pub(crate) fn origin_of(url: &str) -> Option<String> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    let scheme = uri.scheme_str()?;
    let authority = uri.authority()?;
    Some(format!("{scheme}://{authority}"))
}

/// Write a file only its owner can read, replacing what was there.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    // A symlink at the path is refused, never followed.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// A new private file: created exclusively, so nothing at the path is
/// followed or overwritten, synced before it is renamed into place.
fn write_new_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = create_new_private(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// How many body bytes one `fetch` read takes at a time: the most the
/// step ever holds of a body in memory.
const FETCH_CHUNK_BYTES: usize = 64 * 1024;

/// How many redirects a `fetch` follows, as the `http` step's transport
/// does: six requests in all.
const FETCH_REDIRECTS: u32 = 5;

/// How an answer says where its body ends, as its head declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    /// `Content-Length`.
    Length(u64),
    /// `Transfer-Encoding: chunked`, whose terminator ends the body.
    Chunked,
    /// Neither: only the connection closing ends the body, which a cut
    /// looks the same as.
    CloseDelimited,
}

impl Framing {
    fn spelling(self) -> &'static str {
        match self {
            Framing::Length(_) => "content-length",
            Framing::Chunked => "chunked",
            Framing::CloseDelimited => "close-delimited",
        }
    }
}

/// How streaming an answer's body to its file ended.
enum Streamed {
    /// The whole body is in the file: its length and its digest.
    Whole { bytes: u64, sha256: String },
    /// The body passed the ceiling, by its declared length or as it
    /// streamed; what was written is not a file.
    TooLarge { declared: Option<u64> },
    /// The connection ended, or erred, before the body was whole.
    Broken(String),
    /// The file itself could not be written or flushed.
    Unwritable(std::io::Error),
}

/// How many leading body bytes `head-hex` shows: enough for any file
/// signature and a PNG's header chunk.
const HEAD_HEX_BYTES: usize = 64;

/// The first [`HEAD_HEX_BYTES`] bytes, as lower-case hex.
fn hex_head(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().take(HEAD_HEX_BYTES).fold(
        String::with_capacity(HEAD_HEX_BYTES * 2),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

/// Stream `head`'s body to `path` as served: chunk by chunk, so a body
/// of any allowed size is never held whole; hashed as it is written; cut
/// at `max_bytes`, past which reading stops at once. Nothing here
/// decodes, rewrites or redacts: the bytes the server sent are the bytes
/// in the file. `declared` is the length the answer's head named, when
/// it named one: a body declared past the ceiling is refused before the
/// file exists or a byte is read, and a body that ends with another
/// count than that is not whole. The count read before the end comes
/// back for the run's meters.
fn stream_body(
    mut reader: BodyReader,
    declared: Option<u64>,
    path: &std::path::Path,
    max_bytes: u64,
) -> (Streamed, u64) {
    use sha2::Digest as _;
    use std::io::{Read, Write};
    if declared.is_some_and(|declared| declared > max_bytes) {
        return (Streamed::TooLarge { declared }, 0);
    }
    let mut file = match create_new_private(path) {
        Ok(file) => file,
        Err(error) => return (Streamed::Unwritable(error), 0),
    };
    let mut hasher = sha2::Sha256::new();
    let mut chunk = [0u8; FETCH_CHUNK_BYTES];
    let (mut total, mut received) = (0u64, 0u64);
    let outcome = loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => break None,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                break Some(Streamed::Broken(format!("the transport ended it: {error}")));
            }
        };
        received += read as u64;
        if total + read as u64 > max_bytes {
            break Some(Streamed::TooLarge { declared });
        }
        if let Err(error) = file.write_all(&chunk[..read]) {
            break Some(Streamed::Unwritable(error));
        }
        hasher.update(&chunk[..read]);
        total += read as u64;
    };
    match outcome {
        Some(outcome) => (outcome, received),
        // The end of the stream is the body's end only where the answer
        // said so: with a declared length, anything else is not whole.
        None if declared.is_some_and(|declared| declared != total) => (
            Streamed::Broken(format!(
                "it declares {} bytes and {total} arrived",
                declared.unwrap_or_default()
            )),
            received,
        ),
        None => match file.sync_all() {
            Err(error) => (Streamed::Unwritable(error), received),
            Ok(()) => (
                Streamed::Whole {
                    bytes: total,
                    sha256: hex_of(hasher.finalize().as_slice()),
                },
                received,
            ),
        },
    }
}

/// A file a `fetch` is writing under a name no record holds yet
/// (`net/fetch-0001.body.partial`). It is registered with the run's
/// watcher from the moment it exists, so a signal ends the run without
/// it; on every other exit of its scope it is unregistered, and a file
/// still at the path — one the scope left by an error — is removed.
struct Partial<'a> {
    shared: &'a Shared,
    path: PathBuf,
}

impl<'a> Partial<'a> {
    fn arm(shared: &'a Shared, path: &std::path::Path) -> Self {
        crate::interrupt::lock(shared)
            .partials
            .push(path.to_path_buf());
        Self {
            shared,
            path: path.to_path_buf(),
        }
    }
}

impl Drop for Partial<'_> {
    fn drop(&mut self) {
        crate::interrupt::lock(self.shared)
            .partials
            .retain(|held| held != &self.path);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The names one saved body takes in the run tree's `net` directory.
struct Body {
    rel: String,
    path: PathBuf,
    partial: PathBuf,
}

/// Where a hop of a `fetch` stands towards the URL the document named:
/// whether it is the same origin — the same scheme, host and port, a
/// port the scheme's default when the URL names none — and whether it is
/// the same site: the same origin, or a subdomain of its host on its
/// scheme and port. A change of any of the three is another origin, a
/// step up from `http` to `https` included: the document named one
/// origin, and a service on another is not the party it named. A URL
/// that does not parse is another origin too.
fn hop_relation(named: &str, hop: &str) -> (bool, bool) {
    type Origin = (String, String, u16);
    let parse = |url: &str| -> Option<Origin> {
        let uri = url.parse::<ureq::http::Uri>().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let port = match uri.port_u16() {
            Some(port) => port,
            None => match scheme.as_str() {
                "http" => 80,
                "https" => 443,
                _ => return None,
            },
        };
        Some((scheme, uri.host()?.to_ascii_lowercase(), port))
    };
    let (Some(named), Some(hop)): (Option<Origin>, Option<Origin>) = (parse(named), parse(hop))
    else {
        return (false, false);
    };
    let same_scheme_and_port = named.0 == hop.0 && named.2 == hop.2;
    let same_origin = same_scheme_and_port && named.1 == hop.1;
    let subdomain = same_scheme_and_port && hop.1.ends_with(&format!(".{}", named.1));
    (same_origin, same_origin || subdomain)
}

/// Where a redirect's `Location` points, resolved against the URL that
/// answered as a reference is (RFC 3986, section 5): an absolute one
/// stands as written, a network-path one takes the answering URL's
/// scheme, an absolute-path one its authority and a relative one its
/// directory. The fragment is dropped. Only `http` and `https` are
/// followed.
fn resolve_location(base: &str, location: &str) -> Result<String, String> {
    let base: ureq::http::Uri = base
        .parse()
        .map_err(|error| format!("cannot be resolved against the answering url: {error}"))?;
    let scheme = base.scheme().map(|scheme| scheme.as_str().to_owned());
    let authority = base
        .authority()
        .map(|authority| authority.as_str().to_owned());
    let reference = location.split('#').next().unwrap_or_default().trim();
    // A space or a letter of another alphabet is sent percent-encoded, as
    // a browser sends it.
    let reference: String = reference
        .bytes()
        .map(|byte| match byte {
            0x21..=0x7e => char::from(byte).to_string(),
            byte => format!("%{byte:02X}"),
        })
        .collect();
    let reference = reference.as_str();
    let merged = if let Some(rest) = reference.strip_prefix("//") {
        format!("{}://{rest}", scheme.as_deref().unwrap_or_default())
    } else if reference.starts_with('/') {
        format!(
            "{}://{}{reference}",
            scheme.as_deref().unwrap_or_default(),
            authority.as_deref().unwrap_or_default()
        )
    } else if reference.is_empty() || reference.starts_with('?') {
        let kept = base.path();
        format!(
            "{}://{}{kept}{reference}",
            scheme.as_deref().unwrap_or_default(),
            authority.as_deref().unwrap_or_default()
        )
    } else if reference
        .parse::<ureq::http::Uri>()
        .is_ok_and(|uri| uri.scheme().is_some())
    {
        reference.to_owned()
    } else {
        let path = base.path();
        let kept = match path.rfind('/') {
            Some(at) => &path[..=at],
            None => "/",
        };
        format!(
            "{}://{}{kept}{reference}",
            scheme.as_deref().unwrap_or_default(),
            authority.as_deref().unwrap_or_default()
        )
    };
    let resolved: ureq::http::Uri = merged
        .parse()
        .map_err(|error| format!("is no URL a fetch can follow: {error}"))?;
    if !matches!(
        resolved.scheme().map(|scheme| scheme.as_str()),
        Some("http" | "https")
    ) || resolved.authority().is_none()
    {
        return Err("names no http or https URL".to_owned());
    }
    let path = remove_dot_segments(resolved.path());
    let query = resolved
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    let authority = resolved
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .unwrap_or_default();
    Ok(format!(
        "{}://{authority}{path}{query}",
        resolved
            .scheme()
            .map(|scheme| scheme.as_str().to_owned())
            .unwrap_or_default()
    ))
}

/// A path with its `.` and `..` segments removed (RFC 3986, section
/// 5.2.4), as a browser would send it.
fn remove_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/').skip(1) {
        match segment {
            "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut resolved = format!("/{}", out.join("/"));
    if path.ends_with("/.") || path.ends_with("/..") {
        resolved.push('/');
    }
    resolved
}
/// A new private file, created exclusively and never through a
/// symlink, for a caller that streams into it.
fn create_new_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
}

/// One digest as lowercase hex.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The failure of a run tree's `net/` directory that cannot be made.
fn net_unwritable(net: &std::path::Path, error: std::io::Error) -> Failure {
    Failure::coded(
        Code::PersistenceFailed,
        format!("{}: {error}", net.display()),
    )
}

/// The answer's `Content-Type`, trimmed, when it names one.
fn content_type_of(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}
