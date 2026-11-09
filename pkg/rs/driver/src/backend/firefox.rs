//! The firefox engine backend: a headless firefox serving WebDriver
//! BiDi on a picked loopback port, at the `/session` path.

// Recorded against the pinned build 159.0 (probe, 2026-11-08): the
// port answers only the WebSocket handshake there.

use std::net::SocketAddr;

/// The serve arguments for a port the picker chose: headless, the
/// debug port, and the per-run profile directory.
pub(crate) fn argv(port: u16, user_data_dir: &std::path::Path) -> Vec<String> {
    vec![
        "--headless".to_owned(),
        format!("--remote-debugging-port={port}"),
        format!("--profile={}", user_data_dir.display()),
    ]
}

/// The endpoint for a picked port: the remote agent serves WebDriver
/// BiDi at the `/session` path, and nothing else.
pub(crate) fn endpoint(port: u16) -> (String, SocketAddr) {
    (
        format!("ws://127.0.0.1:{port}/session"),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
    )
}
