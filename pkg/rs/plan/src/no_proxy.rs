//! The light class's proxy bypass: a `bypass=` list translated into
//! libcurl's `NO_PROXY` syntax, which lightpanda reads from its
//! environment. Only the forms recorded to bypass on the verified build
//! are emitted (recorded probe, 2026-12-09, lightpanda 1.0.4 and
//! 1.0.7); any other entry is refused, so a host the author sent direct
//! never rides the proxy unnoticed, nor the other way round.
//!
//! libcurl matches a name entry as a domain suffix: `example.test`
//! also sends `www.example.test` direct, and `.example.test` (what
//! `*.example.test` becomes) also sends `example.test` itself direct.
//! A literal `*.` prefix is not a curl form and bypasses nothing, and a
//! bracketed IPv6 address bypasses nothing either; both are rewritten.

/// The hosts every light launch with a proxy sends direct: loopback
/// by name and by address, as chromium does by default.
pub const LIGHT_ALWAYS_DIRECT: &[&str] = &["localhost", ".localhost", "127.0.0.0/8", "::1"];

/// One `bypass=` entry in curl's `NO_PROXY` form, or why the light
/// class cannot honour it.
pub fn light_no_proxy_entry(entry: &str) -> Result<String, String> {
    if entry == "*" {
        return Ok("*".to_owned());
    }
    if entry.contains("://") {
        return Err(format!(
            "the bypass entry {entry:?} names a scheme, which the light class's bypass cannot \
             match on; write the bare host"
        ));
    }
    if entry.starts_with('<') {
        return Err(format!(
            "the bypass entry {entry:?} is a chromium rule the light class's bypass has no form \
             for; loopback is always direct"
        ));
    }
    if let Some(inner) = entry.strip_prefix('[') {
        let Some((address, rest)) = inner.split_once(']') else {
            return Err(format!(
                "the bypass entry {entry:?} opens a bracket it never closes"
            ));
        };
        if !ipv6(address) {
            return Err(format!(
                "the bypass entry {entry:?} is no bracketed IPv6 address"
            ));
        }
        return match rest {
            "" => Ok(address.to_owned()),
            _ => match rest.strip_prefix('/') {
                Some(bits) if prefix(bits, 128) => Ok(format!("{address}/{bits}")),
                _ => Err(format!(
                    "the bypass entry {entry:?} carries a port or a malformed prefix, which the \
                     light class's bypass cannot match on"
                )),
            },
        };
    }
    let (address, bits) = match entry.split_once('/') {
        Some((address, bits)) => (address, Some(bits)),
        None => (entry, None),
    };
    if ipv4(address) {
        return match bits {
            None => Ok(entry.to_owned()),
            Some(bits) if prefix(bits, 32) => Ok(entry.to_owned()),
            Some(_) => Err(format!(
                "the bypass entry {entry:?} has a malformed prefix length"
            )),
        };
    }
    if address.contains("::") || address.matches(':').count() >= 2 {
        if !ipv6(address) {
            return Err(format!("the bypass entry {entry:?} is no IPv6 address"));
        }
        return match bits {
            None => Ok(entry.to_owned()),
            Some(bits) if prefix(bits, 128) => Ok(entry.to_owned()),
            Some(_) => Err(format!(
                "the bypass entry {entry:?} has a malformed prefix length"
            )),
        };
    }
    if bits.is_some() || entry.contains(':') {
        return Err(format!(
            "the bypass entry {entry:?} carries a port or a path, which the light class's bypass \
             cannot match on; write the bare host"
        ));
    }
    let domain = entry.strip_prefix("*.").or_else(|| entry.strip_prefix('.'));
    let name = domain.unwrap_or(entry);
    if !hostname(name) {
        return Err(format!(
            "the bypass entry {entry:?} is no hostname, `*.domain` or `.domain`; the light \
             class's bypass has no other wildcard"
        ));
    }
    Ok(match domain {
        Some(domain) => format!(".{domain}"),
        None => entry.to_owned(),
    })
}

/// The whole `NO_PROXY` value of a light launch: the declared entries
/// translated, then the hosts that are always direct.
pub fn light_no_proxy(bypass: Option<&str>) -> Result<String, String> {
    let mut entries = Vec::new();
    for entry in bypass.into_iter().flat_map(|list| list.split([';', ','])) {
        entries.push(light_no_proxy_entry(entry)?);
    }
    entries.extend(LIGHT_ALWAYS_DIRECT.iter().map(|&entry| entry.to_owned()));
    Ok(entries.join(","))
}

fn hostname(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn ipv4(text: &str) -> bool {
    let octets: Vec<&str> = text.split('.').collect();
    octets.len() == 4
        && octets.iter().all(|octet| {
            !octet.is_empty()
                && octet.len() <= 3
                && octet.bytes().all(|b| b.is_ascii_digit())
                && octet.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

fn ipv6(text: &str) -> bool {
    text.contains(':')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.')
        && text.parse::<std::net::Ipv6Addr>().is_ok()
}

fn prefix(bits: &str, max: u8) -> bool {
    !bits.is_empty()
        && bits.bytes().all(|byte| byte.is_ascii_digit())
        && bits.parse::<u8>().is_ok_and(|value| value <= max)
}
