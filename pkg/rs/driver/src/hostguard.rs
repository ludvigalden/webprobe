//! The `allow-hosts` guard as the router enforces it: every paused
//! request is judged against the run's host patterns before any route
//! rule, and one to another host is failed before it is sent.
//!
//! The router sees only what the page's Fetch domain pauses. A
//! WebSocket, a preconnect, a worker's or a cross-site frame's request
//! and a popup's never pass it, so a browser context opened under the
//! guard also takes a proxy that goes nowhere: a loopback listener of
//! the guard's own that drops every connection, with the allowed hosts
//! (and not loopback) as its bypass list. What the router does not see
//! then fails at the network instead of leaving.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use webprobe_plan::hosts::{HostPattern, allowed};

/// The most refusals one drain holds: past it the rest are counted, not
/// kept, so a page that hammers a refused host cannot grow the list.
const MAX_KEPT: usize = 256;

/// A request the guard failed: its origin (never its path or query,
/// which may carry what a page tried to send out), and whether it was a
/// document (a navigation of a page or a frame, a redirect hop of one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRefusal {
    pub origin: String,
    pub document: bool,
}

/// The run's host patterns, the refusals since the last take, and the
/// sink its contexts' proxy names.
#[derive(Debug)]
pub struct HostGuard {
    patterns: Vec<HostPattern>,
    refused: Mutex<(Vec<HostRefusal>, usize)>,
    /// The document requests refused since the last navigation began,
    /// each frame with the origin its request named, the newest last.
    navigations: Mutex<VecDeque<(String, String)>>,
    sink: Option<Sink>,
}

/// A loopback listener that accepts every connection and closes it at
/// once, until dropped: a proxy through which nothing goes.
#[derive(Debug)]
struct Sink {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl Sink {
    fn start() -> Option<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
        let port = listener.local_addr().ok()?.port();
        listener.set_nonblocking(true).ok()?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        thread::Builder::new()
            .name("webprobe-host-sink".to_owned())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => drop(stream),
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            })
            .ok()?;
        Some(Self { port, stop })
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl HostGuard {
    /// A guard allowing only `patterns`, with its sink listening.
    #[must_use]
    pub fn new(patterns: Vec<HostPattern>) -> Self {
        Self {
            patterns,
            refused: Mutex::new((Vec::new(), 0)),
            navigations: Mutex::new(VecDeque::new()),
            sink: Sink::start(),
        }
    }

    /// The proxy a browser context opened under the guard takes, as
    /// `Target.createBrowserContext`'s `proxyServer` and
    /// `proxyBypassList`: the sink, bypassed for each allowed host on its
    /// port (each default port, for an entry without one) and never for
    /// loopback by default (`<-loopback>`). `None` when the sink could
    /// not listen: the router alone then guards, and the caller says so.
    #[must_use]
    pub fn context_proxy(&self) -> Option<(String, String)> {
        let sink = self.sink.as_ref()?;
        // `<-loopback>` first: Chromium takes the last rule that matches,
        // so an allowed loopback entry after it still goes direct.
        let mut rules: Vec<String> = vec!["<-loopback>".to_owned()];
        for pattern in &self.patterns {
            for rule in pattern.bypass_rules() {
                if !rules.contains(&rule) {
                    rules.push(rule);
                }
            }
        }
        Some((format!("http://127.0.0.1:{}", sink.port), rules.join(";")))
    }

    /// The patterns it allows.
    #[must_use]
    pub fn patterns(&self) -> &[HostPattern] {
        &self.patterns
    }

    /// Whether a request to `url` of CDP resource type `kind`, made by
    /// the frame `frame`, may go; one that may not is recorded.
    pub(crate) fn judge(&self, url: &str, kind: &str, frame: &str) -> bool {
        if allowed(&self.patterns, url) {
            return true;
        }
        let origin = webprobe_plan::hosts::origin_of(url);
        let document = kind.eq_ignore_ascii_case("Document");
        if document {
            let mut navigations = self.navigations.lock().unwrap_or_else(|e| e.into_inner());
            if navigations.len() == MAX_KEPT {
                navigations.pop_front();
            }
            navigations.push_back((frame.to_owned(), origin.clone()));
        }
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        if refused.0.len() < MAX_KEPT {
            refused.0.push(HostRefusal { origin, document });
        } else {
            refused.1 += 1;
        }
        false
    }

    /// Forget the refused document requests seen so far: what
    /// [`HostGuard::refused_navigation`] answers next is about a
    /// navigation that begins now.
    pub(crate) fn begin_navigation(&self) {
        self.navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// The origin of the last document request of `frame` refused since
    /// the navigation began, when one was.
    pub(crate) fn refused_navigation(&self, frame: &str) -> Option<String> {
        self.navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .find(|(theirs, _)| theirs == frame)
            .map(|(_, origin)| origin.clone())
    }

    /// The refusals since the last take, and how many more were not kept.
    pub fn take(&self) -> (Vec<HostRefusal>, usize) {
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *refused)
    }
}
