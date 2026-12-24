//! The light-class backend: lightpanda serving CDP on a loopback port
//! this crate picks before the launch.

use std::fs;
use std::net::{Ipv4Addr, TcpListener};

use crate::Error;
use crate::launch::ProxyLaunch;

/// Where the kernel's ephemeral port window is named.
const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// The lowest port a non-root serve may bind; candidates stay below the
/// ephemeral window so the kernel cannot hand the same port to a peer.
const FLOOR: u16 = 1024;
/// How many probe candidates one pick may try.
const TRIES: u64 = 64;
/// The serve flag that lets a CDP client override the time zone.
pub(crate) const TIMEZONE_FLAG: &str = "--cdp-allow-timezone-override";

/// The serve arguments for a port the picker chose, and the run's
/// proxy when the document declared one; the binary itself is the
/// program, not an argument. The proxy is the bare `http://host:port`:
/// a credential is never here (an argv is readable by every process of
/// the host), neither as userinfo nor as `--proxy-bearer-token`; it
/// answers the proxy's challenge over the debug connection. The proxy
/// is process-wide, which is the light class's whole scope: one browser
/// context at a time, one browser per run. `timezone` passes the flag
/// that lets `Emulation.setTimezoneOverride` apply, and the one that
/// leaves a transfer its time; only a build whose
/// named identity declares the time zone gets them, since a build that
/// predates a flag refuses to start on it.
pub(crate) fn argv(
    port: u16,
    proxy: Option<ProxyLaunch<'_>>,
    timezone: bool,
) -> Result<Vec<String>, Error> {
    let mut argv = vec![
        "serve".to_owned(),
        "--host".to_owned(),
        "127.0.0.1".to_owned(),
        "--port".to_owned(),
        port.to_string(),
    ];
    if timezone {
        // Without it the override is answered and ignored. The zone it
        // sets is process-wide, so the driver moves it to the current
        // page's own whenever a page becomes current.
        argv.push(TIMEZONE_FLAG.to_owned());
        // The engine ends every transfer after 15 seconds of its own
        // accord. A step's limit is the document's to set.
        argv.extend(["--http-timeout".to_owned(), "0".to_owned()]);
        // Unasked, the engine loads no linked stylesheet, and what one
        // hides counts as shown.
        argv.extend(["--load-resources".to_owned(), "stylesheet".to_owned()]);
    }
    if let Some(proxy) = proxy {
        // Vet refuses these under `class light`; a launch reached
        // another way still never hands the browser a proxy it would
        // not apply, nor a credential on its command line.
        if !proxy.url.starts_with("http://") {
            return Err(Error::Protocol(format!(
                "the light engine reaches an http proxy alone, not {:?}",
                proxy.url
            )));
        }
        let authority = &proxy.url["http://".len()..];
        if authority.contains('@') {
            return Err(Error::Protocol(
                "the proxy url carries userinfo, which never goes on a command line".to_owned(),
            ));
        }
        argv.push("--http-proxy".to_owned());
        argv.push(proxy.url.to_owned());
    }
    Ok(argv)
}

/// The `NO_PROXY` value of a light launch with a proxy: the declared
/// bypass in libcurl's form, then loopback by name and address. An
/// entry curl cannot honour is refused, never dropped.
pub(crate) fn no_proxy(proxy: ProxyLaunch<'_>) -> Result<String, Error> {
    webprobe_plan::light_no_proxy(proxy.bypass).map_err(Error::Protocol)
}

/// The endpoint for a picked port: lightpanda's debug websocket sits at
/// the root path.
pub(crate) fn endpoint(port: u16) -> (String, std::net::SocketAddr) {
    (
        format!("ws://127.0.0.1:{port}/"),
        std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
    )
}

/// Pick a loopback port for the serve, deterministically seeded by the
/// grant id, below the kernel's ephemeral window and free at the moment
/// of asking. The browser is handed this port; if it cannot bind it,
/// the readiness cap names the failure — there is no silent re-pick.
pub(crate) fn pick_port(seed: &str) -> Result<u16, Error> {
    let window = ephemeral_floor()?;
    let span = u64::from(window.saturating_sub(FLOOR)).max(1);
    let mut mixed = fnv(seed.as_bytes());
    for _ in 0..TRIES {
        mixed = mixed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let candidate = FLOOR + u16::try_from(mixed % span).unwrap_or(0);
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, candidate));
        if probe.is_ok() {
            return Ok(candidate);
        }
    }
    Err(Error::BackendLaunchFailed(format!(
        "no loopback port under {window} was free across {TRIES} probes"
    )))
}

/// The ephemeral window's lower bound: no serve port may fall inside
/// it. A missing or malformed file refuses the launch by name.
fn ephemeral_floor() -> Result<u16, Error> {
    let text = fs::read_to_string(PORT_RANGE)
        .map_err(|error| Error::BackendLaunchFailed(format!("{PORT_RANGE}: {error}")))?;
    let low = text
        .split_whitespace()
        .next()
        .and_then(|first| first.parse::<u16>().ok())
        .ok_or_else(|| Error::BackendLaunchFailed(format!("{PORT_RANGE} holds no lower bound")))?;
    if low <= FLOOR {
        return Err(Error::BackendLaunchFailed(format!(
            "{PORT_RANGE} names {low}, leaving no window below it"
        )));
    }
    Ok(low)
}

/// FNV-1a over the seed, the whole of it.
fn fnv(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
