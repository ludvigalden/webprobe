//! The webkit engine backend: the pinned WPE MiniBrowser in
//! automation mode, serving the remote-inspector protocol on a
//! picked loopback port, at the root path.

use std::net::SocketAddr;

/// The serve arguments for a port the picker chose: headless (which
/// also selects the WPE build through the launcher), automation, no
/// startup page (the root connection then attaches to the automation
/// backend, not a page's inspector), the debug port, and the per-run
/// profile directory.
pub(crate) fn argv(port: u16, user_data_dir: &std::path::Path) -> Vec<String> {
    vec![
        "--headless".to_owned(),
        "--automation".to_owned(),
        "--no-startup-window".to_owned(),
        format!("--remote-debugging-port={port}"),
        format!("--profile-dir={}", user_data_dir.display()),
    ]
}

/// The endpoint for a picked port: the automation server answers at
/// the root path.
pub(crate) fn endpoint(port: u16) -> (String, SocketAddr) {
    (
        format!("ws://127.0.0.1:{port}/"),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
    )
}
