//! One websocket client on one reader thread: the reader owns the
//! socket, callers wait on reply slots, events fan out by method. On
//! close or error every waiter and subscriber learns, none hangs.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tungstenite::client::client_with_config as ws_client;
use tungstenite::handshake::HandshakeError;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Error as WsError, Message, WebSocket};

use crate::Error;

/// How long the websocket handshake may take once the endpoint answers.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the reader waits for something to read or to write before it
/// checks the close bound.
const READ_SLICE: Duration = Duration::from_millis(20);
/// How long the reader waits for the close echo before it drops the
/// socket; also the bound [`Transport::close`] waits for the reader.
pub const CLOSE_BOUND: Duration = Duration::from_secs(5);

/// One subscription: the method it follows, and optionally one string
/// parameter an event must carry to be queued.
struct Subscriber {
    method: String,
    /// A string parameter the event must carry, when the subscription
    /// asked for one.
    param: Option<(String, String)>,
    events: Sender<Event>,
}

/// One protocol event, demuxed already: its method, the session it
/// belongs to, and its parameters.
#[derive(Clone, Debug)]
pub struct Event {
    pub method: String,
    pub session_id: Option<String>,
    /// The webkit engine's page-proxy routing key, when the envelope
    /// carried one.
    pub page_proxy_id: Option<String>,
    pub params: Value,
}

impl Event {
    /// The webkit engine's page-proxy routing key: a page's events and
    /// tunneled replies carry `pageProxyId` on the envelope, the
    /// browser-level events none.
    pub fn page_proxy(&self) -> Option<&str> {
        self.page_proxy_id.as_deref()
    }
}
/// What the caller may ask the reader to put on the wire.
enum Write {
    Request(String),
    Close(Sender<CloseReport>),
}

/// How a graceful close ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseReport {
    /// The close handshake's duration, rounded up to whole
    /// milliseconds, so any real round trip reads as at least one.
    pub close_ms: u64,
    /// Whether the peer echoed the close frame within the bound.
    pub graceful: bool,
}

/// What a reply slot receives: the result object, the error the
/// protocol returned, or word that the transport ended.
type Reply = Result<Value, Ended>;

/// Why a reply never came: the protocol's own error, or the transport
/// ending before the answer.
#[derive(Clone, Debug)]
enum Ended {
    /// The protocol answered with an error object.
    Rejected(String),
    /// The transport ended; the answer never came.
    Ended(String),
}

/// State the reader and every handle share.
/// Takes secrets out of a text, in place.
pub type Redact = Arc<dyn Fn(&mut String) + Send + Sync>;

struct Shared {
    slots: Mutex<HashMap<u64, Sender<Reply>>>,
    subscribers: Mutex<Vec<Subscriber>>,
    next_id: AtomicU64,
    /// Why the transport ended, once it has.
    dead: Mutex<Option<String>>,
    write_tx: Sender<Write>,
    /// Rouses the reader once something waits to be written.
    rouse: UnixStream,
    /// The network counter every event passes before it fans out.
    net: crate::netcount::NetCounter,
    /// The sessions whose dialogs are answered, once one's are.
    kept: Mutex<Option<BTreeSet<String>>>,
    /// What each session's page asked for and was refused, as a clause of
    /// the next step's words.
    refused: Mutex<HashMap<String, String>>,
    /// What takes the run's secrets out of a text.
    redact: Mutex<Option<Redact>>,
    /// The sessions whose page lost its renderer.
    crashed: Mutex<BTreeSet<String>>,
    /// The sessions the browser let go: their page, frame or worker closed.
    closed: Mutex<BTreeSet<String>>,
    /// How many documents each session's page has gone to.
    documents: Mutex<HashMap<String, u64>>,
    /// What ends a wait for a page's answer before its deadline.
    cancel: Mutex<Option<crate::cancel::Cancel>>,
    /// When the step that runs is to end, where the document says so.
    limit: Mutex<Option<Limit>>,
}

impl Shared {
    /// Hand the reader something to write, and rouse it.
    fn write(&self, write: Write) -> Result<(), ()> {
        self.write_tx.send(write).map_err(|_| ())?;
        // A bell too full to ring is ringing already.
        let _ = (&self.rouse).write(&[1]);
        Ok(())
    }
}

/// A handle to the one websocket client. Cheap to clone; every clone
/// talks over the same reader thread.
#[derive(Clone)]
pub struct Transport {
    shared: Arc<Shared>,
    reader: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// The new pages that wait for whoever sets them up.
    pub(crate) holds: Arc<crate::workers::Holds>,
}

/// A command on the wire whose reply has not been read yet.
pub struct Sent {
    id: u64,
    method: String,
    /// Whether a page is to answer, and not the browser itself.
    page: bool,
    /// The session it was asked of.
    session: Option<String>,
    /// The page's session, where a script of webprobe's is to run in it.
    runs_in: Option<String>,
    wait: Receiver<Reply>,
    shared: Arc<Shared>,
}

/// The time of the running step.
#[derive(Clone, Copy)]
struct Limit {
    until: Instant,
    /// The document sets it, so nothing goes on past it.
    written: bool,
}

/// How long a page has to answer once the run is cancelled: ample for one
/// that runs, and no wait for one that hangs.
const CANCELLED_GRACE: Duration = Duration::from_millis(500);

/// What is said of a page that closed with a command unanswered.
pub(crate) const CLOSED: &str = "the page closed and did not answer";

/// How long a page's answer may still come once the page went to another
/// document: a capture asked of the one that is gone mostly never does.
const LEFT_GRACE: Duration = Duration::from_secs(1);

impl Sent {
    /// Whether the page that is to run the script lost its renderer.
    fn crashed(&self) -> bool {
        let crashed = self.shared.crashed.lock().unwrap();
        self.runs_in
            .as_ref()
            .is_some_and(|session| crashed.contains(session))
    }

    /// Whether the page that is to answer was closed.
    fn closed(&self) -> bool {
        let closed = self.shared.closed.lock().unwrap();
        self.session
            .as_ref()
            .is_some_and(|session| closed.contains(session))
    }

    /// Whether the page is at another document than its `stands`th.
    fn left(&self, stands: Option<u64>) -> bool {
        stands
            .zip(self.session.as_ref())
            .is_some_and(|(stands, session)| documents(&self.shared, session) != stands)
    }

    /// The reply, awaited to the deadline, or to shortly after the run is
    /// cancelled, or the page crashed, closed or left the document it is
    /// asked of (its `stands`th), where a page is to give it.
    fn answer(&self, deadline: Duration, stands: Option<u64>) -> Result<Reply, RecvTimeoutError> {
        let cancel = self.shared.cancel.lock().unwrap().clone();
        let Some(cancel) = cancel.filter(|_| self.page) else {
            return self.wait.recv_timeout(deadline);
        };
        let slice = Duration::from_millis(50);
        let mut left = deadline;
        let mut seen = false;
        let mut moved = false;
        loop {
            if !seen && (cancel.tripped() || self.crashed() || self.closed()) {
                seen = true;
                left = left.min(CANCELLED_GRACE);
            }
            if !moved && self.left(stands) {
                moved = true;
                left = left.min(LEFT_GRACE);
            }
            let started = Instant::now();
            match self.wait.recv_timeout(slice.min(left)) {
                Err(RecvTimeoutError::Timeout) => {}
                answer => return answer,
            }
            left = left.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(RecvTimeoutError::Timeout);
            }
        }
    }

    /// The command's reply, within `deadline` from now, or by shortly after
    /// the end of a step whose limit the document sets.
    pub fn wait(self, deadline: Duration) -> Result<Value, Error> {
        self.wait_at(deadline, None)
    }

    /// The same, of a page that is to stand at its `stands`th document.
    fn wait_at(self, deadline: Duration, stands: Option<u64>) -> Result<Value, Error> {
        let limit = *self.shared.limit.lock().unwrap();
        let written = limit.filter(|limit| self.page && limit.written);
        let deadline = written.map_or(deadline, |limit| {
            let left = limit.until.saturating_duration_since(Instant::now());
            deadline.min(left + CANCELLED_GRACE)
        });
        let asked = Instant::now();
        let answer = self.answer(deadline, stands);
        self.shared.slots.lock().unwrap().remove(&self.id);
        let closed = self.closed();
        let method = self.method;
        match answer {
            Ok(Ok(value)) => Ok(value),
            // The method rides along: a bare rejection such as "No
            // resource with given identifier found" cannot say which call
            // met it.
            Ok(Err(Ended::Rejected(why))) => Err(Error::Protocol(format!("{method}: {why}"))),
            Ok(Err(Ended::Ended(why))) => Err(Error::BackendCrashed(why)),
            Err(RecvTimeoutError::Timeout) if closed => {
                Err(Error::Protocol(format!("{method}: {CLOSED}")))
            }
            Err(RecvTimeoutError::Timeout) => Err(Error::CallDeadline(format!(
                "{method} answered nothing within {} ms",
                deadline.min(asked.elapsed()).as_millis()
            ))),
            Err(RecvTimeoutError::Disconnected) => Err(Error::BackendCrashed(
                shared_dead(&self.shared).unwrap_or_else(|| "the reader ended".to_owned()),
            )),
        }
    }
}

impl Transport {
    /// Connect to `url` (loopback `ws://`), completing the handshake
    /// within `HANDSHAKE_TIMEOUT`. A refused endpoint or a handshake
    /// that never completes is a launch failure; once the TCP connection
    /// stands, an ended peer is a crash.
    pub fn connect(url: &str, endpoint: SocketAddr) -> Result<Self, Error> {
        let stream = TcpStream::connect_timeout(&endpoint, HANDSHAKE_TIMEOUT).map_err(|error| {
            Error::BackendLaunchFailed(format!("connecting to {endpoint}: {error}"))
        })?;
        stream
            .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT)))
            .map_err(|error| Error::BackendCrashed(format!("the socket: {error}")))?;
        let socket = handshake(url, stream, Instant::now() + HANDSHAKE_TIMEOUT)?;
        let (write_tx, write_rx) = channel();
        let (rouse, roused) = UnixStream::pair()
            .and_then(|(rouse, roused)| {
                rouse.set_nonblocking(true)?;
                roused.set_nonblocking(true)?;
                Ok((rouse, roused))
            })
            .map_err(|error| Error::BackendCrashed(format!("the reader's bell: {error}")))?;
        let shared = Arc::new(Shared {
            slots: Mutex::new(HashMap::new()),
            subscribers: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(0),
            dead: Mutex::new(None),
            write_tx,
            rouse,
            net: crate::netcount::NetCounter::default(),
            kept: Mutex::new(None),
            refused: Mutex::new(HashMap::new()),
            redact: Mutex::new(None),
            crashed: Mutex::new(BTreeSet::new()),
            closed: Mutex::new(BTreeSet::new()),
            documents: Mutex::new(HashMap::new()),
            cancel: Mutex::new(None),
            limit: Mutex::new(None),
        });
        let watched = Arc::clone(&shared);
        // Joined on every normal close before the grant can be
        // released; a signal ends the process with the browser, whose
        // teardown closes the socket.
        let reader = Builder::new()
            .name("webprobe-cdp".to_owned())
            .spawn(move || read_loop(socket, write_rx, roused, watched))
            .map_err(|error| Error::BackendCrashed(format!("the reader thread: {error}")))?;
        Ok(Self {
            shared,
            reader: Arc::new(Mutex::new(Some(reader))),
            holds: Arc::default(),
        })
    }

    /// The next event, within `deadline`, or none once the run is
    /// cancelled.
    pub(crate) fn next(
        &self,
        events: &Receiver<Event>,
        deadline: Duration,
    ) -> Result<Event, RecvTimeoutError> {
        let cancel = self.shared.cancel.lock().unwrap().clone();
        let started = Instant::now();
        loop {
            let left = deadline.saturating_sub(started.elapsed());
            match events.recv_timeout(left.min(Duration::from_millis(50))) {
                Err(RecvTimeoutError::Timeout)
                    if !left.is_zero() && !cancel.as_ref().is_some_and(|it| it.tripped()) => {}
                answer => return answer,
            }
        }
    }

    /// Hold what a page is asked from now on to a step's own time:
    /// `written` where the document sets it.
    pub(crate) fn limit(&self, within: Option<Duration>, written: bool) {
        *self.shared.limit.lock().unwrap() = within.map(|within| Limit {
            until: Instant::now() + within,
            written,
        });
    }

    /// How long a page may take over one answer: the time the running step
    /// has left, for a page that is slow to come or busy answers when it
    /// can, and the usual bound outside a step or near its end.
    pub(crate) fn patience(&self) -> Duration {
        let limit = *self.shared.limit.lock().unwrap();
        let left = limit.map(|limit| limit.until.saturating_duration_since(Instant::now()));
        left.unwrap_or_default().max(crate::session::CALL_TIMEOUT)
    }

    /// Have `cancel` end the wait for a page that does not answer.
    pub(crate) fn cancel_with(&self, cancel: crate::cancel::Cancel) {
        *self.shared.cancel.lock().unwrap() = Some(cancel);
    }

    /// One command, correlated by id, with its own deadline. A
    /// session-scoped command carries its `sessionId` (flat mode).
    pub fn call(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        deadline: Duration,
    ) -> Result<Value, Error> {
        self.call_routed(method, params, session_id, None, deadline)
    }

    /// One command whose envelope may also carry a webkit page-proxy
    /// routing key beside the CDP session key.
    pub fn call_routed(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        page_proxy: Option<&str>,
        deadline: Duration,
    ) -> Result<Value, Error> {
        self.send_routed(method, params, session_id, page_proxy)?
            .wait(deadline)
    }

    /// Send one command now and answer a handle to its reply, so a
    /// caller can put several on the wire before any answers: a target
    /// paused at start answers nothing until it is released, yet takes
    /// the commands sent before the release in order.
    pub fn send(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Sent, Error> {
        self.send_routed(method, params, session_id, None)
    }

    fn send_routed(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        page_proxy: Option<&str>,
    ) -> Result<Sent, Error> {
        if let Some(why) = shared_dead(&self.shared) {
            return Err(Error::BackendCrashed(why));
        }
        let id = self.shared.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let mut request = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session_id {
            request["sessionId"] = Value::String(session.to_owned());
        }
        if let Some(proxy) = page_proxy {
            request["pageProxyId"] = Value::String(proxy.to_owned());
        }
        let (reply, wait) = channel();
        self.shared.slots.lock().unwrap().insert(id, reply);
        if self
            .shared
            .write(Write::Request(request.to_string()))
            .is_err()
        {
            self.shared.slots.lock().unwrap().remove(&id);
            return Err(Error::BackendCrashed(
                "the reader is gone; the request was never sent".to_owned(),
            ));
        }
        Ok(Sent {
            id,
            method: method.to_owned(),
            page: session_id.is_some() || page_proxy.is_some(),
            session: session_id.map(str::to_owned),
            runs_in: session_id
                .filter(|_| method.starts_with("Runtime."))
                .map(str::to_owned),
            wait,
            shared: Arc::clone(&self.shared),
        })
    }

    /// Every event whose method is `method`, from this call on. The
    /// receiver ends when the transport does.
    pub fn subscribe(&self, method: &str) -> Receiver<Event> {
        self.subscribe_with(method, None)
    }

    /// One command asked of the document a page stands at, its
    /// `stands`th: it is not waited for long once the page is at another.
    pub(crate) fn call_at(
        &self,
        method: &str,
        params: Value,
        session: &str,
        stands: u64,
        deadline: Duration,
    ) -> Result<Value, Error> {
        self.send(method, params, Some(session))?
            .wait_at(deadline, Some(stands))
    }

    /// How many documents the page of `session` has gone to: another number
    /// than before says that it stands at another one.
    pub(crate) fn documents(&self, session: &str) -> u64 {
        documents(&self.shared, session)
    }

    /// Whether the browser let `session` go: its page was closed.
    pub(crate) fn closed(&self, session: &str) -> bool {
        self.shared.closed.lock().unwrap().contains(session)
    }

    /// Whether the page of `session` lost its renderer.
    pub(crate) fn crashed(&self, session: &str) -> bool {
        self.shared.crashed.lock().unwrap().contains(session)
    }

    /// Keep `session` among those whose dialogs are answered; whether it
    /// is the first, for which the caller starts the one answering
    /// thread.
    pub(crate) fn keep(&self, session: &str) -> bool {
        let mut kept = self.shared.kept.lock().unwrap();
        let first = kept.is_none();
        kept.get_or_insert_default().insert(session.to_owned());
        first
    }

    /// Whether `session` is one whose dialogs are answered: another
    /// program's page in an attached browser is not.
    pub(crate) fn keeps(&self, session: &str) -> bool {
        let kept = self.shared.kept.lock().unwrap();
        kept.as_ref().is_some_and(|kept| kept.contains(session))
    }

    /// Take the run's secrets out of what a page says with `redact`.
    pub(crate) fn redact_with(&self, redact: Redact) {
        *self.shared.redact.lock().unwrap() = Some(redact);
    }

    /// Whether `text` holds one of the run's secrets.
    pub(crate) fn holds_secret(&self, text: &str) -> bool {
        let redact = self.shared.redact.lock().unwrap().clone();
        redact.is_some_and(|redact| {
            let mut out = text.to_owned();
            redact(&mut out);
            out != text
        })
    }

    /// The start of what a page says, for a step to repeat: its secrets
    /// are out before it is cut, since a part of one is not known again.
    pub(crate) fn redacted(&self, said: &str) -> String {
        let mut said = said.to_owned();
        let redact = self.shared.redact.lock().unwrap().clone();
        if let Some(redact) = redact {
            redact(&mut said);
        }
        said
    }

    pub(crate) fn brief(&self, said: &str) -> String {
        const SHOWN: usize = 80;
        let said = self.redacted(said);
        let mut words: String = said.chars().take(SHOWN).collect();
        if words.len() < said.len() {
            words.push('…');
        }
        words
    }

    /// Keep what a page of `session` asked for and was refused.
    pub(crate) fn refuse(&self, session: &str, clause: String) {
        let mut refused = self.shared.refused.lock().unwrap();
        refused.insert(session.to_owned(), clause);
    }

    /// Take the clause [`Self::refuse`] kept last for `session`.
    pub(crate) fn take_refused(&self, session: &str) -> Option<String> {
        self.shared.refused.lock().unwrap().remove(session)
    }

    /// Every event whose method is `method` and whose string parameter
    /// `key` is `value`, from this call on: the filter runs before the
    /// event is queued, so an inbox that is rarely read holds only what
    /// it asked for.
    pub fn subscribe_matching(&self, method: &str, key: &str, value: &str) -> Receiver<Event> {
        self.subscribe_with(method, Some((key.to_owned(), value.to_owned())))
    }

    /// Subscribe to several methods over one channel, which keeps the
    /// order their events came in.
    pub(crate) fn subscribe_all(&self, methods: &[&str]) -> Receiver<Event> {
        let (events, inbox) = channel();
        let mut subscribers = self.shared.subscribers.lock().unwrap();
        for method in methods {
            subscribers.push(Subscriber {
                method: (*method).to_owned(),
                param: None,
                events: events.clone(),
            });
        }
        inbox
    }

    fn subscribe_with(&self, method: &str, param: Option<(String, String)>) -> Receiver<Event> {
        let (events, inbox) = channel();
        self.shared.subscribers.lock().unwrap().push(Subscriber {
            method: method.to_owned(),
            param,
            events,
        });
        inbox
    }

    /// Graceful close: send the close frame, wait for the echo within
    /// `bound`, then join the reader. The socket is dropped either way;
    /// the report says how the close ended.
    pub fn close(&self, bound: Duration) -> CloseReport {
        let (report_back, reported) = channel();
        let _ = self.shared.write(Write::Close(report_back));
        let report = reported
            .recv_timeout(bound + READ_SLICE * 2)
            .ok()
            .unwrap_or(CloseReport {
                close_ms: 0,
                graceful: false,
            });
        if let Some(reader) = self.reader.lock().unwrap().take() {
            let _ = reader.join();
        }
        report
    }

    /// The network counter's cumulative reading: every request any
    /// session of this connection reported since it opened.
    pub fn net_counts(&self) -> crate::netcount::NetCounts {
        self.shared.net.snapshot()
    }

    /// The network counter itself, for the driver to leave its own
    /// page-side requests out of it.
    pub(crate) fn net(&self) -> &crate::netcount::NetCounter {
        &self.shared.net
    }

    /// Why the transport ended, once it has.
    pub fn dead(&self) -> Option<String> {
        shared_dead(&self.shared)
    }
}

/// The longest message read from a browser. One carries a whole
/// console line, script result, response body or screenshot, and one
/// past the limit ends the connection and with it the run.
const MESSAGE_MAX: usize = 256 * 1024 * 1024;

fn documents(shared: &Shared, session: &str) -> u64 {
    let documents = shared.documents.lock().unwrap();
    documents.get(session).copied().unwrap_or_default()
}

fn shared_dead(shared: &Shared) -> Option<String> {
    shared.dead.lock().unwrap().clone()
}

/// The client handshake, resumed across quiet reads until its deadline.
/// A peer that stays silent to the deadline never started; a peer that
/// ends once the connection stands crashed.
fn handshake(
    url: &str,
    stream: TcpStream,
    deadline: Instant,
) -> Result<WebSocket<TcpStream>, Error> {
    let endpoint = endpoint_of(url)?;
    let classify = |error: WsError| match error {
        WsError::Io(ref io) if is_quiet(io) => Error::BackendLaunchFailed(format!(
            "{endpoint} completed no websocket handshake within {} ms",
            HANDSHAKE_TIMEOUT.as_millis()
        )),
        other => Error::BackendCrashed(format!("the websocket handshake with {endpoint}: {other}")),
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(MESSAGE_MAX))
        .max_frame_size(Some(MESSAGE_MAX));
    let mut pending = match ws_client(url, stream, Some(config)) {
        Ok((socket, _)) => return Ok(socket),
        Err(HandshakeError::Failure(error)) => return Err(classify(error)),
        Err(HandshakeError::Interrupted(mid)) => mid,
    };
    loop {
        if Instant::now() >= deadline {
            return Err(Error::BackendLaunchFailed(format!(
                "{endpoint} completed no websocket handshake within {} ms",
                HANDSHAKE_TIMEOUT.as_millis()
            )));
        }
        match pending.handshake() {
            Ok((socket, _)) => return Ok(socket),
            Err(HandshakeError::Failure(error)) => return Err(classify(error)),
            // The quiet read only means "not yet": resume until the
            // deadline, any other failure is classified above.
            Err(HandshakeError::Interrupted(resumed)) => {
                pending = resumed;
                std::thread::sleep(POLL_SLICE);
            }
        }
    }
}

/// How long the handshake resumer waits between attempts.
const POLL_SLICE: Duration = Duration::from_millis(20);

/// Wait until the socket can be read, a write is handed over or, while
/// part of one is still unsent (`unsent`), the socket takes more; at most
/// [`READ_SLICE`].
fn wait_for_work(socket: &TcpStream, roused: &UnixStream, unsent: bool) {
    let watch = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let wanted = libc::POLLIN | if unsent { libc::POLLOUT } else { 0 };
    let mut watched = [
        watch(socket.as_raw_fd(), wanted),
        watch(roused.as_raw_fd(), libc::POLLIN),
    ];
    let slice = i32::try_from(READ_SLICE.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: both descriptors are borrowed from open sockets for the
    // call, and the count is the array's own.
    unsafe {
        libc::poll(watched.as_mut_ptr(), watched.len() as libc::nfds_t, slice);
    }
}

/// The reader: owns the socket, services writes between reads, and ends
/// once on the close echo, an error, or the close bound. The socket never
/// blocks it: it waits only when there is nothing to read or to write, so
/// a request goes out as soon as it is made.
fn read_loop(
    mut socket: WebSocket<TcpStream>,
    writes: Receiver<Write>,
    mut roused: UnixStream,
    shared: Arc<Shared>,
) {
    let mut closing: Option<(Instant, Option<Sender<CloseReport>>)> = None;
    let report_of = |closing: &mut Option<(Instant, Option<Sender<CloseReport>>)>,
                     graceful: bool| {
        if let Some((started, report)) = closing.take() {
            let close_ms =
                u64::try_from(started.elapsed().as_micros().div_ceil(1_000)).unwrap_or(u64::MAX);
            if let Some(report) = report {
                let _ = report.send(CloseReport { close_ms, graceful });
            }
        }
    };
    let end = |shared: &Shared, error: WsError| {
        let why = format!("the websocket ended: {error}");
        *shared.dead.lock().unwrap() = Some(why.clone());
        for (_, wait) in shared.slots.lock().unwrap().drain() {
            let _ = wait.send(Err(Ended::Ended(why.clone())));
        }
    };
    if let Err(error) = socket.get_ref().set_nonblocking(true) {
        end(&shared, WsError::Io(error));
    }
    loop {
        // The bell is emptied before the queue is looked at, so one that
        // rings after the look is still heard by the wait below.
        while matches!(roused.read(&mut [0; 64]), Ok(1..)) {}
        let mut idle = false;
        match writes.try_recv() {
            Ok(Write::Request(text)) => {
                if let Err(error) = socket.send(Message::text(text))
                    && !is_poll(&error)
                {
                    end(&shared, error);
                    break;
                }
            }
            // The close frame goes out now; the echo or the bound ends
            // the loop below.
            Ok(Write::Close(report)) => {
                closing = Some((Instant::now(), Some(report)));
                if let Err(error) = socket.close(None)
                    && !is_poll(&error)
                {
                    end(&shared, error);
                    break;
                }
            }
            Err(_) => idle = true,
        }
        let unsent = match socket.flush() {
            Ok(()) => false,
            Err(error) if is_poll(&error) => true,
            Err(error) => {
                end(&shared, error);
                break;
            }
        };
        match socket.read() {
            Ok(Message::Text(text)) => dispatch(&shared, text.as_str()),
            Ok(Message::Close(_)) => {
                report_of(&mut closing, true);
                break;
            }
            Ok(_) => {}
            Err(error) if is_poll(&error) => {
                if idle {
                    wait_for_work(socket.get_ref(), &roused, unsent);
                }
            }
            Err(error) => {
                end(&shared, error);
                report_of(&mut closing, false);
                break;
            }
        }
        if let Some((started, _)) = closing
            && started.elapsed() >= CLOSE_BOUND
        {
            report_of(&mut closing, false);
            break;
        }
    }
    // Whatever still waits learns the transport ended.
    let why = shared_dead(&shared).unwrap_or_else(|| "the transport closed".to_owned());
    for (_, wait) in shared.slots.lock().unwrap().drain() {
        let _ = wait.send(Err(Ended::Ended(why.clone())));
    }
    shared.subscribers.lock().unwrap().clear();
}

/// Whether an io error only says "nothing to read or write right now".
fn is_quiet(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Whether a websocket error only says "nothing to read or write right
/// now" on a nonblocking or time-sliced stream.
fn is_poll(error: &WsError) -> bool {
    matches!(error, WsError::Io(error) if is_quiet(error))
}

/// The text of an error reply. CDP nests its message in an `error`
/// object; WebDriver BiDi puts a bare error class in `error` and the
/// detail beside it in `message`, so the class alone ("unknown error")
/// would hide why the command failed.
fn rejection(reply: &Value, error: &Value) -> String {
    if let Some(message) = error.get("message").and_then(Value::as_str) {
        return message.to_owned();
    }
    let detail = reply
        .get("message")
        .and_then(Value::as_str)
        .filter(|message| !message.is_empty());
    match (error.as_str(), detail) {
        (Some(class), Some(detail)) => format!("{class}: {detail}"),
        (Some(class), None) => class.to_owned(),
        (None, Some(detail)) => detail.to_owned(),
        (None, None) => error.to_string(),
    }
}

/// Read a browser's JSON. A page's text may hold half of a surrogate
/// pair, an emoji cut in two; the browser spells it `\ud83d`, which no
/// Rust string holds, so it reads as U+FFFD, as it is drawn.
pub(crate) fn parse_json(text: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(text).or_else(|error| match without_halves(text) {
        Some(whole) => serde_json::from_str(&whole),
        None => Err(error),
    })
}

/// `text` with each unpaired surrogate escape replaced; `None` when it
/// holds none.
fn without_halves(text: &str) -> Option<String> {
    let unit = |at: usize| {
        let digits = text.get(at..at + 6)?.strip_prefix("\\u")?;
        u32::from_str_radix(digits, 16).ok()
    };
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut from, mut at) = (0, 0);
    while at < bytes.len() {
        if bytes[at] != b'\\' {
            at += 1;
            continue;
        }
        at += match unit(at) {
            Some(0xD800..=0xDBFF) if matches!(unit(at + 6), Some(0xDC00..=0xDFFF)) => 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(&text[from..at]);
                out.push_str("\\ufffd");
                from = at + 6;
                6
            }
            _ => 2,
        };
    }
    (from > 0).then(|| out + &text[from..])
}

/// Route one text frame: a reply to its slot, or an event to its
/// subscribers.
fn dispatch(shared: &Shared, text: &str) {
    let value: Value = match parse_json(text) {
        Ok(value) => value,
        Err(_) => return,
    };
    if let Some(id) = value.get("id").and_then(Value::as_u64) {
        let wait = shared.slots.lock().unwrap().remove(&id);
        if let Some(wait) = wait {
            let answer = match value.get("error") {
                Some(error) => Err(Ended::Rejected(rejection(&value, error))),
                None => Ok(value.get("result").cloned().unwrap_or(Value::Null)),
            };
            let _ = wait.send(answer);
        }
        return;
    }
    let Some(method) = value.get("method").and_then(Value::as_str) else {
        return;
    };
    let event = Event {
        method: method.to_owned(),
        session_id: value
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        page_proxy_id: value
            .get("pageProxyId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        params: value.get("params").cloned().unwrap_or(Value::Null),
    };
    shared
        .net
        .observe(&event.method, event.session_id.as_deref(), &event.params);
    if event.method == "Inspector.targetCrashed"
        && let Some(session) = &event.session_id
    {
        shared.crashed.lock().unwrap().insert(session.clone());
    }
    if event.method == "Target.detachedFromTarget"
        && let Some(session) = event.params.get("sessionId").and_then(Value::as_str)
    {
        // Said closed before its count goes: a count of none is read as a
        // move otherwise.
        shared.closed.lock().unwrap().insert(session.to_owned());
        shared.documents.lock().unwrap().remove(session);
    }
    if event.method == "Page.frameNavigated"
        && event.params.pointer("/frame/parentId").is_none()
        && let Some(session) = &event.session_id
    {
        let mut documents = shared.documents.lock().unwrap();
        *documents.entry(session.clone()).or_default() += 1;
    }
    // A page that loads again has a new renderer.
    if matches!(
        event.method.as_str(),
        "Inspector.targetReloadedAfterCrash" | "Page.loadEventFired" | "Page.frameNavigated"
    ) && let Some(session) = &event.session_id
    {
        shared.crashed.lock().unwrap().remove(session);
    }
    // One whose receiver is gone goes too.
    shared.subscribers.lock().unwrap().retain(|subscriber| {
        let wanted = subscriber.method == event.method
            && subscriber.param.as_ref().is_none_or(|(key, value)| {
                event.params.get(key).and_then(Value::as_str) == Some(value.as_str())
            });
        !wanted || subscriber.events.send(event.clone()).is_ok()
    });
}

/// A `ws://host:port/...` url's address, for endpoints this crate
/// builds itself.
pub(crate) fn endpoint_of(url: &str) -> Result<SocketAddr, Error> {
    let authority = url
        .strip_prefix("ws://")
        .and_then(|rest| rest.split('/').next())
        .ok_or_else(|| Error::Protocol(format!("{url:?} is no ws:// url")))?;
    authority
        .parse()
        .map_err(|error| Error::Protocol(format!("{url:?} names no address: {error}")))
}
