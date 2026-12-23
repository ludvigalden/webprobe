//! The `allow-hosts` header's patterns: which hosts a page of the run
//! may send a request to, as the driver's router judges every request.

use std::fmt;

/// One entry of `allow-hosts`, as rendered: a host pattern
/// (`en.wikipedia.org`, `*.wikimedia.org`, `127.0.0.1`, each with an
/// optional `:port`) or a URL origin (`http://127.0.0.1:8080`, which a
/// `serve` binds), never a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPattern {
    /// The scheme an origin entry names; a host pattern takes `http` and
    /// `https` alike.
    scheme: Option<String>,
    /// The name or address, lowercase, without the `*.`.
    host: String,
    /// `*.`: exactly one more label before `host`.
    wildcard: bool,
    /// The port; without one, the scheme's default (80 or 443).
    port: Option<u16>,
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(scheme) = &self.scheme {
            write!(f, "{scheme}://")?;
        }
        if self.wildcard {
            f.write_str("*.")?;
        }
        f.write_str(&self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

/// The most entries one `allow-hosts` may hold, all its nodes together.
pub const MAX_HOSTS: usize = 64;

impl HostPattern {
    /// An entry as written once rendered.
    ///
    /// # Errors
    ///
    /// Why it is no host pattern or origin, as a clause.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (scheme, rest) = match text.split_once("://") {
            Some((scheme, rest)) => {
                let scheme = scheme.to_ascii_lowercase();
                if scheme != "http" && scheme != "https" {
                    return Err("an origin's scheme is http or https".to_owned());
                }
                (Some(scheme), rest)
            }
            None => (None, text),
        };
        // An origin as a URL prints it (`http://127.0.0.1:8080/`, a
        // `serve` binding or the base): one trailing `/`, no more.
        let rest = match scheme {
            Some(_) => rest.strip_suffix('/').unwrap_or(rest),
            None => rest,
        };
        if rest.contains(['/', '?', '#', '@', '\\']) || rest.chars().any(char::is_whitespace) {
            return Err(
                "an entry names a host and an optional port: no path, query, user or space"
                    .to_owned(),
            );
        }
        let (name, port) = match rest.rsplit_once(':') {
            Some((name, port)) => {
                let digits = !port.is_empty()
                    && port.len() <= 5
                    && !port.starts_with('0')
                    && port.bytes().all(|b| b.is_ascii_digit());
                match port.parse::<u16>() {
                    Ok(port) if digits => (name, Some(port)),
                    _ => return Err("a port is a number from 1 to 65535".to_owned()),
                }
            }
            None => (rest, None),
        };
        let name = name.to_ascii_lowercase();
        let (wildcard, host) = match name.strip_prefix("*.") {
            Some(host) => (true, host.to_owned()),
            None => (false, name),
        };
        if wildcard && scheme.is_some() {
            return Err("an origin names one host, never `*.`".to_owned());
        }
        if ipv4(&host) {
            if wildcard {
                return Err("`*.` goes before a name, never an address".to_owned());
            }
        } else if !(host == "localhost" && !wildcard) && !dns_name(&host) {
            return Err(
                "a host is a DNS name of two or more labels, `localhost` or an IPv4 address"
                    .to_owned(),
            );
        }
        Ok(Self {
            scheme,
            host,
            wildcard,
            port,
        })
    }

    /// The pattern as a browser proxy's bypass rules: `host:port`, one
    /// for each port it admits (80 and 443 where it names none and no
    /// scheme), `*.` kept. A bypass rule matches `*.` at any depth where
    /// [`HostPattern::allows`] takes one label; the router still judges
    /// every request it sees by the narrower rule.
    #[must_use]
    pub fn bypass_rules(&self) -> Vec<String> {
        let name = if self.wildcard {
            format!("*.{}", self.host)
        } else {
            self.host.clone()
        };
        let ports: Vec<u16> = match (self.port, self.scheme.as_deref()) {
            (Some(port), _) => vec![port],
            (None, Some("http")) => vec![80],
            (None, Some(_)) => vec![443],
            (None, None) => vec![80, 443],
        };
        ports
            .into_iter()
            .map(|port| format!("{name}:{port}"))
            .collect()
    }

    /// Whether a request to `url` goes to this host: the URL's scheme is
    /// http or https (the origin's own, for an origin entry), its host is
    /// this one (or one label more, for `*.`), and its port this one, or
    /// the scheme's default where the pattern names none.
    #[must_use]
    pub fn allows(&self, url: &str) -> bool {
        let Some(target) = Target::of(url) else {
            return false;
        };
        if let Some(scheme) = &self.scheme
            && *scheme != target.scheme
        {
            return false;
        }
        let default = if target.scheme == "https" { 443 } else { 80 };
        let wanted = self.port.unwrap_or(match self.scheme.as_deref() {
            Some("https") => 443,
            Some(_) => 80,
            None => default,
        });
        if target.port.unwrap_or(default) != wanted {
            return false;
        }
        if self.wildcard {
            target
                .host
                .split_once('.')
                .is_some_and(|(label, after)| !label.is_empty() && after == self.host)
        } else {
            target.host == self.host
        }
    }
}

/// Whether some pattern of `patterns` allows `url`, or the URL is one no
/// network request reaches: `data:`, `blob:` and `about:`.
#[must_use]
pub fn allowed(patterns: &[HostPattern], url: &str) -> bool {
    let lower = url.trim_start().to_ascii_lowercase();
    if lower.starts_with("data:") || lower.starts_with("blob:") || lower.starts_with("about:") {
        return true;
    }
    patterns.iter().any(|pattern| pattern.allows(url))
}

/// A request URL's scheme, host and port, as a browser writes one:
/// lowercase scheme and host, user information dropped.
/// What a refusal shows of a URL: its origin, `scheme://host[:port]`,
/// with no user, path, query or fragment, so that what a page tried to
/// send out is not copied into the records; `scheme:` alone for a
/// scheme the guard does not admit, or `?` for no URL.
#[must_use]
pub fn origin_of(url: &str) -> String {
    match Target::of(url) {
        Some(target) => match target.port {
            Some(port) => format!("{}://{}:{port}", target.scheme, target.host),
            None => format!("{}://{}", target.scheme, target.host),
        },
        // An address of version 6 stands in brackets: `http://[::1]:9222`.
        None if let Some((scheme, rest)) = url.trim().split_once("://[")
            && let Some((host, after)) = rest.split_once(']')
            && host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b":.".contains(&b))
            && scheme.bytes().all(|b| b.is_ascii_alphabetic()) =>
        {
            let port: String = after
                .chars()
                .take(6)
                .take_while(|c| *c == ':' || c.is_ascii_digit())
                .collect();
            format!("{}://[{host}]{port}", scheme.to_ascii_lowercase())
        }
        None => match url.trim().split_once(':') {
            Some((scheme, _))
                if !scheme.is_empty()
                    && scheme.len() <= 32
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) =>
            {
                format!("{}:", scheme.to_ascii_lowercase())
            }
            _ => "?".to_owned(),
        },
    }
}

struct Target {
    scheme: String,
    host: String,
    port: Option<u16>,
}

impl Target {
    fn of(url: &str) -> Option<Self> {
        let (scheme, rest) = url.trim().split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        if authority.starts_with('[') {
            // An IPv6 literal: no pattern names one.
            return None;
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, "")) => (host, None),
            Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
            None => (authority, None),
        };
        // One trailing dot names the same host; a browser refuses more.
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        Some(Self { scheme, host, port })
    }
}

/// Four decimal octets.
fn ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// A DNS name of two or more labels of letters, digits and inner
/// hyphens, whose last label is not all digits.
fn dns_name(text: &str) -> bool {
    let labels: Vec<&str> = text.split('.').collect();
    labels.len() >= 2
        && text.len() <= 253
        && labels.iter().all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0] != b'-'
                && bytes[bytes.len() - 1] != b'-'
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        })
        && !labels
            .last()
            .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
}
