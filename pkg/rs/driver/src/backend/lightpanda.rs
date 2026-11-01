//! The light-class backend: lightpanda serving CDP on a loopback port
//! this crate picks before the launch.

use std::fs;
use std::net::{Ipv4Addr, TcpListener};

use crate::Error;

/// Where the kernel's ephemeral port window is named.
const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// The lowest port a non-root serve may bind; candidates stay below the
/// ephemeral window so the kernel cannot hand the same port to a peer.
const FLOOR: u16 = 1024;
/// How many probe candidates one pick may try.
const TRIES: u64 = 64;

/// The serve arguments for a port the picker chose; the binary itself
/// is the program, not an argument.
pub(crate) fn argv(port: u16) -> Vec<String> {
    vec![
        "serve".to_owned(),
        "--host".to_owned(),
        "127.0.0.1".to_owned(),
        "--port".to_owned(),
        port.to_string(),
    ]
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
