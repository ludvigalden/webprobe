//! The TLS front: a run-scoped TLS endpoint on loopback in front of a
//! plain-HTTP upstream on loopback, so a run's browser reaches a local
//! stack as `https://HOST/` — the port-less https origin its cookies
//! and origin checks are written for — while the stack itself speaks
//! plain HTTP.
//!
//! Each front host gets its own listener on `127.0.0.1` with an
//! ephemeral port; the browser's resolver rule for the host is
//! rewritten onto that listener, and the listener relays the decrypted
//! bytes, unmodified, to the host's `--map-host` upstream. The
//! certificates are minted per run: a CA name-constrained to exactly
//! the front hosts signs one leaf naming exactly those hosts. Neither
//! private key is ever written anywhere: both live only in this
//! process, and the CA key is dropped once the leaf is signed, so
//! nothing can issue a second certificate. The browser trusts the leaf
//! by its SPKI hash alone (`--ignore-certificate-errors-spki-list`),
//! never by a blanket ignore and never through any trust store; since
//! that pin also clears a name mismatch, each listener answers only the
//! SNI of its own host and refuses every other handshake.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, PublicKeyData as _,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::hostmap::{self, HostRule};

/// How long a client may take to finish its handshake.
const HANDSHAKE_CAP: Duration = Duration::from_secs(10);
/// How long the upstream may take to accept a connection.
const CONNECT_CAP: Duration = Duration::from_secs(10);
/// How often an idle listener looks at the stop flag.
const ACCEPT_POLL_MS: libc::c_int = 100;
/// How many connections one front serves at once; beyond it a
/// connection is refused and counted, never queued without bound.
const LIVE_MAX: usize = 256;
/// How many refusal reasons the record keeps, in order of arrival.
const REASONS_KEPT: usize = 16;
/// The one application protocol offered: the upstream speaks HTTP/1.1.
const ALPN: &[u8] = b"http/1.1";

/// Judge the `--tls-host` names against the `--map-host` rules: each
/// name once, each with a rule, and each rule naming the upstream's
/// port, since without one the upstream would be the url's own port
/// speaking plain HTTP where TLS is expected.
pub fn check(rules: &[HostRule], hosts: &[String]) -> Result<(), String> {
    for (at, host) in hosts.iter().enumerate() {
        if hosts[..at].contains(host) {
            return Err(format!(
                "{host} is named more than once; name each TLS hostname once"
            ));
        }
        let Some(rule) = hostmap::lookup(rules, host) else {
            return Err(format!(
                "{host} has no --map-host rule; a TLS hostname fronts the plain-HTTP upstream \
                 its rule names, as in --map-host {host}=127.0.0.1:PORT"
            ));
        };
        if rule.port().is_none() {
            return Err(format!(
                "the --map-host rule for {host} names no port; a TLS hostname needs the port \
                 its plain-HTTP upstream listens on, as in --map-host {host}=127.0.0.1:PORT"
            ));
        }
    }
    Ok(())
}

/// A running front: the minted certificates, one listener per host,
/// and the counters its record reads. Dropping it stops every listener
/// and every connection.
pub struct TlsFront {
    hosts: Vec<String>,
    spki: String,
    leaf: CertificateDer<'static>,
    ca: CertificateDer<'static>,
    not_before: String,
    not_after: String,
    fronts: Vec<Front>,
    shared: Arc<Shared>,
}

/// One host's listener and where it relays to.
struct Front {
    host: String,
    listen: SocketAddr,
    upstream: SocketAddr,
    accept: Option<JoinHandle<()>>,
}

/// What every thread of a front reads and counts.
#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    connections: AtomicU64,
    refused: AtomicU64,
    reasons: Mutex<Vec<String>>,
    live: Mutex<Vec<Live>>,
}

/// One connection in flight: the client socket the teardown shuts and
/// the thread it joins.
struct Live {
    client: TcpStream,
    thread: JoinHandle<()>,
}

impl Shared {
    fn refuse(&self, reason: String) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        let mut reasons = lock(&self.reasons);
        if reasons.len() < REASONS_KEPT {
            reasons.push(reason);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl TlsFront {
    /// Mint the run's certificates and start one listener per host in
    /// `hosts`, each relaying to its rule's upstream. The names are
    /// judged first, as [`check`] judges them.
    pub fn start(rules: &[HostRule], hosts: &[String]) -> Result<TlsFront, String> {
        check(rules, hosts)?;
        if hosts.is_empty() {
            return Err("a TLS front needs at least one hostname".to_owned());
        }
        let minted = mint(hosts)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let signing = provider
            .key_provider
            .load_private_key(minted.key)
            .map_err(|error| format!("the leaf key: {error}"))?;
        let certified = Arc::new(CertifiedKey::new(
            vec![minted.leaf.clone(), minted.ca.clone()],
            signing,
        ));
        let shared = Arc::new(Shared::default());
        let mut front = TlsFront {
            hosts: hosts.to_vec(),
            spki: minted.spki,
            leaf: minted.leaf,
            ca: minted.ca,
            not_before: minted.not_before,
            not_after: minted.not_after,
            fronts: Vec::new(),
            shared: Arc::clone(&shared),
        };
        for host in hosts {
            // `check` proved the rule and its port.
            let Some(rule) = hostmap::lookup(rules, host) else {
                return Err(format!("{host} has no --map-host rule"));
            };
            let upstream = rule.socket(0);
            let config = server_config(&provider, host, &certified)?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|error| format!("a loopback listener for {host}: {error}"))?;
            let listen = listener
                .local_addr()
                .map_err(|error| format!("the listener for {host}: {error}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|error| format!("the listener for {host}: {error}"))?;
            let accept = {
                let shared = Arc::clone(&shared);
                let name = host.clone();
                thread::Builder::new()
                    .name(format!("tls-front {host}"))
                    .spawn(move || accept_loop(&listener, &name, &config, upstream, &shared))
                    .map_err(|error| format!("the front thread for {host}: {error}"))?
            };
            front.fronts.push(Front {
                host: host.clone(),
                listen,
                upstream,
                accept: Some(accept),
            });
        }
        Ok(front)
    }

    /// The hostnames the front serves.
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    /// The base64 SHA-256 of the leaf's SubjectPublicKeyInfo: the one
    /// hash the browser pins.
    pub fn spki(&self) -> &str {
        &self.spki
    }

    /// The run CA's certificate, the one root webprobe's own client
    /// trusts for a front host.
    pub fn ca_der(&self) -> &[u8] {
        self.ca.as_ref()
    }

    /// The public certificates, leaf first, as PEM: what the run tree
    /// keeps. No private key is ever part of it.
    pub fn certificates_pem(&self) -> String {
        let mut pem = pem_block(self.leaf.as_ref());
        pem.push_str(&pem_block(self.ca.as_ref()));
        pem
    }

    /// The rules the browser and the `http` step resolve under: every
    /// front host onto its listener, every other rule as given.
    pub fn browser_rules(&self, rules: &[HostRule]) -> Vec<HostRule> {
        rules
            .iter()
            .map(
                |rule| match self.fronts.iter().find(|front| front.host == rule.host()) {
                    Some(front) => rule.onto(front.listen.port()),
                    None => rule.clone(),
                },
            )
            .collect()
    }

    /// Whether every front host is among `rules`: a launch whose rules
    /// do not name a front's host would pin a certificate no rule
    /// routes to.
    pub fn covers(&self, rules: &[HostRule]) -> Result<(), String> {
        for host in &self.hosts {
            if hostmap::lookup(rules, host).is_none() {
                return Err(format!(
                    "the TLS front serves {host}, which no hostname rule maps"
                ));
            }
        }
        Ok(())
    }

    /// The run record's entry: the hosts, the pinned hash, the
    /// certificates' digests and validity, and each listener with its
    /// upstream. Private keys are recorded as what they are: in memory
    /// only.
    pub fn record(&self) -> Value {
        json!({
            "hosts": self.hosts,
            "spki_sha256": self.spki,
            "leaf_sha256": hex_sha256(self.leaf.as_ref()),
            "ca_sha256": hex_sha256(self.ca.as_ref()),
            "not_before": self.not_before,
            "not_after": self.not_after,
            "private_keys": "memory",
            "fronts": self.fronts.iter().map(|front| json!({
                "host": front.host,
                "listen": front.listen.to_string(),
                "upstream": front.upstream.to_string(),
            })).collect::<Vec<_>>(),
        })
    }

    /// What the listeners saw so far: connections accepted, handshakes
    /// or connections refused, and the first refusal reasons.
    pub fn traffic(&self) -> Value {
        json!({
            "connections": self.shared.connections.load(Ordering::Relaxed),
            "refused": self.shared.refused.load(Ordering::Relaxed),
            "reasons": *lock(&self.shared.reasons),
        })
    }
}

impl Drop for TlsFront {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for front in &mut self.fronts {
            if let Some(accept) = front.accept.take() {
                let _ = accept.join();
            }
        }
        let live = std::mem::take(&mut *lock(&self.shared.live));
        for connection in &live {
            let _ = connection.client.shutdown(Shutdown::Both);
        }
        for connection in live {
            let _ = connection.thread.join();
        }
    }
}

/// The minted material: the two certificates, the leaf's key (the only
/// private key that outlives `mint`), the pinned hash and the validity.
struct Minted {
    leaf: CertificateDer<'static>,
    ca: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    spki: String,
    not_before: String,
    not_after: String,
}

/// A CA name-constrained to exactly `hosts`, and one leaf it signs
/// naming exactly `hosts`, both ECDSA P-256, valid from the day before
/// today to two days after it (UTC). The CA key is dropped before this
/// returns.
fn mint(hosts: &[String]) -> Result<Minted, String> {
    let failed = |what: &str, error: rcgen::Error| format!("the TLS front's {what}: {error}");
    let algorithm = &rcgen::PKCS_ECDSA_P256_SHA256;
    let today = days_since_epoch()?;
    let (not_before, not_after) = (today - 1, today + 2);
    let date = |days: i64| {
        let (year, month, day) = civil(days);
        rcgen::date_time_ymd(year, month, day)
    };
    let ymd = |days: i64| {
        let (year, month, day) = civil(days);
        format!("{year:04}-{month:02}-{day:02}")
    };

    let ca_key = KeyPair::generate_for(algorithm).map_err(|e| failed("CA key", e))?;
    let mut ca = CertificateParams::new(Vec::<String>::new()).map_err(|e| failed("CA", e))?;
    ca.distinguished_name = DistinguishedName::new();
    ca.distinguished_name
        .push(DnType::CommonName, "webprobe run TLS front CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.name_constraints = Some(NameConstraints {
        permitted_subtrees: hosts
            .iter()
            .map(|host| GeneralSubtree::DnsName(host.clone()))
            .collect(),
        excluded_subtrees: Vec::new(),
    });
    ca.not_before = date(not_before);
    ca.not_after = date(not_after);
    let ca_cert = ca.self_signed(&ca_key).map_err(|e| failed("CA", e))?;
    let issuer = Issuer::new(ca, ca_key);

    let leaf_key = KeyPair::generate_for(algorithm).map_err(|e| failed("leaf key", e))?;
    let mut leaf = CertificateParams::new(hosts.to_vec()).map_err(|e| failed("leaf", e))?;
    leaf.distinguished_name = DistinguishedName::new();
    leaf.distinguished_name
        .push(DnType::CommonName, hosts[0].as_str());
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    leaf.not_before = date(not_before);
    leaf.not_after = date(not_after);
    let leaf_cert = leaf
        .signed_by(&leaf_key, &issuer)
        .map_err(|e| failed("leaf", e))?;
    // The CA key ends here: nothing can sign a second certificate.
    drop(issuer);

    let spki = base64::engine::general_purpose::STANDARD
        .encode(Sha256::digest(leaf_key.subject_public_key_info()));
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    Ok(Minted {
        leaf: leaf_cert.der().clone(),
        ca: ca_cert.der().clone(),
        key,
        spki,
        not_before: ymd(not_before),
        not_after: ymd(not_after),
    })
}

/// One listener's TLS configuration: TLS 1.3, HTTP/1.1 alone, and the
/// certificate answered only to a client asking for `host`.
fn server_config(
    provider: &Arc<CryptoProvider>,
    host: &str,
    certified: &Arc<CertifiedKey>,
) -> Result<Arc<ServerConfig>, String> {
    let mut config = ServerConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("the TLS front's configuration: {error}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneName {
            host: host.to_owned(),
            certified: Arc::clone(certified),
        }));
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// The certificate for exactly one name: a ClientHello without SNI,
/// or naming any other host, gets none, and the handshake fails.
#[derive(Debug)]
struct OneName {
    host: String,
    certified: Arc<CertifiedKey>,
}

impl ResolvesServerCert for OneName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        (hello.server_name() == Some(self.host.as_str())).then(|| Arc::clone(&self.certified))
    }
}

/// Accept until the front stops: each connection on its own thread,
/// at most [`LIVE_MAX`] at once.
fn accept_loop(
    listener: &TcpListener,
    host: &str,
    config: &Arc<ServerConfig>,
    upstream: SocketAddr,
    shared: &Arc<Shared>,
) {
    let mut poll = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !shared.stop.load(Ordering::Relaxed) {
        poll.revents = 0;
        // SAFETY: one pollfd that outlives the call, count 1.
        let ready = unsafe { libc::poll(&mut poll, 1, ACCEPT_POLL_MS) };
        if ready <= 0 {
            continue;
        }
        let client = match listener.accept() {
            Ok((client, _)) => client,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => {
                shared.refuse(format!("{host}: accept: {error}"));
                continue;
            }
        };
        shared.connections.fetch_add(1, Ordering::Relaxed);
        let mut live = lock(&shared.live);
        live.retain(|connection| !connection.thread.is_finished());
        if live.len() >= LIVE_MAX {
            drop(live);
            shared.refuse(format!(
                "{host}: more than {LIVE_MAX} connections at once; one was closed"
            ));
            continue;
        }
        let Ok(handle) = client.try_clone() else {
            drop(live);
            shared.refuse(format!("{host}: a connection could not be tracked"));
            continue;
        };
        let thread = {
            let config = Arc::clone(config);
            let shared = Arc::clone(shared);
            let host = host.to_owned();
            thread::Builder::new()
                .name(format!("tls-front {host} conn"))
                .spawn(move || {
                    if let Err(reason) = serve(client, &host, config, upstream) {
                        shared.refuse(format!("{host}: {reason}"));
                    }
                })
        };
        match thread {
            Ok(thread) => live.push(Live {
                client: handle,
                thread,
            }),
            Err(error) => {
                drop(live);
                let _ = handle.shutdown(Shutdown::Both);
                shared.refuse(format!("{host}: a connection thread: {error}"));
            }
        }
    }
}

/// One connection: the handshake, bounded; then the upstream; then the
/// bytes both ways until either side ends.
fn serve(
    client: TcpStream,
    host: &str,
    config: Arc<ServerConfig>,
    upstream: SocketAddr,
) -> Result<(), String> {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(HANDSHAKE_CAP));
    let _ = client.set_write_timeout(Some(HANDSHAKE_CAP));
    let mut conn =
        ServerConnection::new(config).map_err(|error| format!("a connection: {error}"))?;
    if let Err(error) = conn.complete_io(&mut &client) {
        // A client that hangs up before it says anything (a browser's
        // unused preconnect) was never refused.
        if error.kind() == io::ErrorKind::UnexpectedEof && conn.server_name().is_none() {
            return Ok(());
        }
        let asked = match conn.server_name() {
            Some(name) if name != host => format!(", asking for {name:?}"),
            Some(_) => String::new(),
            None => ", naming no server".to_owned(),
        };
        return Err(format!("a handshake was refused{asked}: {error}"));
    }
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let upstream = TcpStream::connect_timeout(&upstream, CONNECT_CAP).map_err(|error| {
        let _ = client.shutdown(Shutdown::Both);
        format!("the upstream {upstream}: {error}")
    })?;
    // Plaintext that arrived with the handshake goes first.
    let mut early = Vec::new();
    drain_plaintext(&mut conn, &mut early);
    (&upstream)
        .write_all(&early)
        .map_err(|error| format!("the upstream: {error}"))?;
    let conn = Arc::new(Mutex::new(conn));
    let back = {
        let conn = Arc::clone(&conn);
        let client = client
            .try_clone()
            .map_err(|error| format!("the connection: {error}"))?;
        let upstream = upstream
            .try_clone()
            .map_err(|error| format!("the upstream: {error}"))?;
        thread::Builder::new()
            .name("tls-front back".to_owned())
            .spawn(move || upstream_to_client(&upstream, &client, &conn))
            .map_err(|error| format!("the relay thread: {error}"))?
    };
    client_to_upstream(&client, &upstream, &conn);
    let _ = back.join();
    Ok(())
}

/// The request direction: TLS records in, plaintext to the upstream.
/// A clean close half-closes the upstream so its answer still flows
/// back; any failure closes both.
fn client_to_upstream(client: &TcpStream, upstream: &TcpStream, conn: &Mutex<ServerConnection>) {
    let mut buffer = vec![0u8; 16 * 1024];
    let clean = loop {
        let read = match (&*client).read(&mut buffer) {
            Ok(0) => break true,
            Ok(read) => read,
            Err(_) => break false,
        };
        let mut plain = Vec::new();
        let mut closed = false;
        let processed = {
            let mut conn = lock(conn);
            let mut slice = &buffer[..read];
            let mut processed = Ok(());
            while !slice.is_empty() {
                if conn.read_tls(&mut slice).is_err() {
                    processed = Err(());
                    break;
                }
                match conn.process_new_packets() {
                    Ok(state) => closed |= state.peer_has_closed(),
                    Err(_) => {
                        // The alert rustls queued goes out before the close.
                        let _ = flush(&mut conn, client);
                        processed = Err(());
                        break;
                    }
                }
                drain_plaintext(&mut conn, &mut plain);
            }
            if processed.is_ok() && flush(&mut conn, client).is_err() {
                processed = Err(());
            }
            processed
        };
        if processed.is_err() || (&*upstream).write_all(&plain).is_err() {
            break false;
        }
        if closed {
            break true;
        }
    };
    if clean {
        let _ = upstream.shutdown(Shutdown::Write);
    } else {
        let _ = upstream.shutdown(Shutdown::Both);
        let _ = client.shutdown(Shutdown::Both);
    }
}

/// The answer direction: plaintext from the upstream, TLS records out.
/// The upstream's end becomes a close_notify.
fn upstream_to_client(upstream: &TcpStream, client: &TcpStream, conn: &Mutex<ServerConnection>) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match (&*upstream).read(&mut buffer) {
            Ok(0) | Err(_) => {
                let mut conn = lock(conn);
                conn.send_close_notify();
                let _ = flush(&mut conn, client);
                let _ = client.shutdown(Shutdown::Write);
                return;
            }
            Ok(read) => {
                let mut conn = lock(conn);
                if conn.writer().write_all(&buffer[..read]).is_err()
                    || flush(&mut conn, client).is_err()
                {
                    let _ = client.shutdown(Shutdown::Both);
                    let _ = upstream.shutdown(Shutdown::Both);
                    return;
                }
            }
        }
    }
}

/// Every plaintext byte rustls holds, appended to `into`.
fn drain_plaintext(conn: &mut ServerConnection, into: &mut Vec<u8>) {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match conn.reader().read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => into.extend_from_slice(&chunk[..read]),
        }
    }
}

/// Every TLS record rustls has queued, written to the client.
fn flush(conn: &mut ServerConnection, client: &TcpStream) -> io::Result<()> {
    while conn.wants_write() {
        conn.write_tls(&mut &*client)?;
    }
    Ok(())
}

/// One DER blob as a PEM certificate block.
fn pem_block(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whole days since the Unix epoch, UTC.
fn days_since_epoch() -> Result<i64, String> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock reads before the Unix epoch".to_owned())?
        .as_secs();
    i64::try_from(seconds / 86_400).map_err(|_| "the clock is out of range".to_owned())
}

/// The civil date of a day count since the epoch (the proleptic
/// Gregorian calendar, as X.509 times are).
fn civil(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        i32::try_from(year).unwrap_or(i32::MAX),
        u8::try_from(month).unwrap_or(1),
        u8::try_from(day).unwrap_or(1),
    )
}
