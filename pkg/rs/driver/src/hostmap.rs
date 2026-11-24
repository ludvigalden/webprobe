//! Hostname mapping: the exact hostnames a run's browser resolves to an
//! IPv4 loopback address the caller names, inside the browser alone.
//! Nothing on the host changes: no hosts file, no resolver
//! configuration. A rule names one hostname, never a pattern, and only
//! a loopback target, so a mapped name can never reach another host.

use std::net::{Ipv4Addr, SocketAddr};

use serde_json::{Value, json};

/// The longest hostname DNS carries (RFC 1035 §2.3.4).
const NAME_MAX: usize = 253;
/// The longest label DNS carries (RFC 1035 §2.3.4).
const LABEL_MAX: usize = 63;

/// One exact hostname the browser resolves to a loopback address, and
/// the port its connections go to when the rule names one; without a
/// port, the url's own port is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRule {
    host: String,
    address: Ipv4Addr,
    port: Option<u16>,
}

impl HostRule {
    /// One `HOST=ADDRESS[:PORT]` spelling. The host is a lowercase,
    /// fully written DNS name of at least two labels; `*.localhost`,
    /// numeric hosts and patterns are refused. The address is an IPv4
    /// loopback address (`127.0.0.0/8`); the port, when given, is
    /// `1..=65535`.
    pub fn parse(word: &str) -> Result<HostRule, String> {
        let invalid = |why: &str| format!("invalid value `{word}`: {why}");
        let Some((host, target)) = word.split_once('=') else {
            return Err(invalid("expected HOST=ADDRESS[:PORT]"));
        };
        host_valid(host).map_err(|why| invalid(&why))?;
        let (address, port) = match target.rsplit_once(':') {
            Some((address, port)) => (address, Some(port)),
            None => (target, None),
        };
        if target.starts_with('[') || address.contains(':') {
            return Err(invalid(
                "an IPv6 target is not supported; name an IPv4 loopback address in 127.0.0.0/8",
            ));
        }
        let address: Ipv4Addr = address.parse().map_err(|_| {
            invalid(&format!(
                "{address:?} is not an IPv4 address; name one in 127.0.0.0/8"
            ))
        })?;
        if !address.is_loopback() {
            return Err(invalid(&format!(
                "{address} is not a loopback address; a mapping points a hostname only at \
                 127.0.0.0/8, so a mapped name never reaches another host"
            )));
        }
        let port =
            match port {
                None => None,
                Some(digits) => {
                    let parsed = digits
                        .bytes()
                        .all(|byte| byte.is_ascii_digit())
                        .then(|| digits.parse::<u16>().ok())
                        .flatten()
                        .filter(|port| *port != 0);
                    Some(parsed.ok_or_else(|| {
                        invalid(&format!("{digits:?} is not a port in 1..=65535"))
                    })?)
                }
            };
        Ok(HostRule {
            host: host.to_owned(),
            address,
            port,
        })
    }

    /// The mapped hostname.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The loopback address the hostname resolves to.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// The port connections go to, when the rule names one.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The target as written: `ADDRESS` or `ADDRESS:PORT`.
    pub fn target(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.address),
            None => self.address.to_string(),
        }
    }

    /// Where a connection to the hostname on `port` goes.
    pub fn socket(&self, port: u16) -> SocketAddr {
        SocketAddr::from((self.address, self.port.unwrap_or(port)))
    }

    /// The run record's entry: the hostname, the address, and the port
    /// (`null` where the url's own port is kept).
    pub fn record(&self) -> Value {
        json!({
            "host": self.host,
            "address": self.address.to_string(),
            "port": self.port,
        })
    }

    /// The same hostname onto `port` on `127.0.0.1`: where a TLS front
    /// listens for it.
    pub(crate) fn onto(&self, port: u16) -> HostRule {
        HostRule {
            host: self.host.clone(),
            address: Ipv4Addr::LOCALHOST,
            port: Some(port),
        }
    }

    /// The chromium resolver rule: the hostname, matched exactly, onto
    /// the target.
    pub(crate) fn chromium(&self) -> String {
        format!("MAP {} {}", self.host, self.target())
    }
}

/// A set of rules taken as one: a hostname mapped twice is refused,
/// whatever its targets, so no rule silently wins over another.
pub fn distinct(rules: &[HostRule]) -> Result<(), String> {
    for (at, rule) in rules.iter().enumerate() {
        if rules[..at].iter().any(|earlier| earlier.host == rule.host) {
            return Err(format!(
                "{} is mapped more than once; map each hostname once",
                rule.host
            ));
        }
    }
    Ok(())
}

/// The rule for `host`, when one maps it.
pub fn lookup<'a>(rules: &'a [HostRule], host: &str) -> Option<&'a HostRule> {
    rules.iter().find(|rule| rule.host == host)
}

/// A hostname a rule may map: lowercase letters, digits and hyphens in
/// dot-separated labels, at least two of them, the last not numeric
/// (a url reads that as an IPv4 address) and not `localhost` (every
/// run already pins `*.localhost` to loopback).
fn host_valid(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("expected HOST=ADDRESS[:PORT]".to_owned());
    }
    if host.contains('*') {
        return Err(
            "a rule names one exact hostname, never a pattern; map each hostname by name"
                .to_owned(),
        );
    }
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(format!(
            "{host:?} holds uppercase letters; write the hostname in lowercase"
        ));
    }
    if !host.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
    }) {
        return Err(format!(
            "{host:?} is not a hostname: only a-z, 0-9, `-` and `.` may appear"
        ));
    }
    if host.len() > NAME_MAX {
        return Err(format!("{host:?} is longer than {NAME_MAX} bytes"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err(format!("{host:?} holds an empty label"));
        }
        if label.len() > LABEL_MAX {
            return Err(format!(
                "{host:?} holds a label longer than {LABEL_MAX} bytes"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "{host:?} holds a label that starts or ends with `-`"
            ));
        }
    }
    let Some(last) = labels.last().filter(|_| labels.len() >= 2) else {
        return Err(format!(
            "{host:?} is a single label; map a fully written hostname such as app.example.test"
        ));
    };
    if last.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "{host:?} ends in a numeric label, which a url reads as an IPv4 address, never a \
             hostname to resolve"
        ));
    }
    if *last == "localhost" {
        return Err(format!(
            "{host:?} is under localhost, which every run already resolves to 127.0.0.1"
        ));
    }
    Ok(())
}
