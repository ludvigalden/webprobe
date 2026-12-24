//! The URL patterns of `route`, `response`, `navigation` and
//! `expect-no-request`: globs over the whole address, `**` across `/` and
//! `*` within a segment.

/// Why no address a page asks for can match `pattern`, if none can. A
/// check that no such request was sent would hold whatever the page does,
/// and a route would answer nothing. `handed` is a `navigation`, which hears
/// addresses the browser hands to another program too: `mailto:`, `tel:` or
/// one an application made up.
pub fn unmatchable(pattern: &str, handed: bool) -> Option<String> {
    // A `#` that no `${…}` holds is the page's own part of an address.
    if pattern.contains('#') {
        return Some(format!(
            "no address matches {pattern:?}: an address is matched as its server is asked for it, \
             without the `#` part"
        ));
    }
    // What a `${…}` stands for is known when the step runs.
    let known = pattern.split("${").next().unwrap_or_default();
    let whole = known.len() == pattern.len();
    let literal = known.split('*').next().unwrap_or_default();
    let open = literal.len() < known.len() || !whole;
    let bad = match literal.split_once(':') {
        // `host:8080/…`: a host and its port, where the scheme goes.
        Some((host, rest)) => {
            let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            (host == "localhost" || host.contains('.'))
                && after.len() < rest.len()
                && after.starts_with('/')
        }
        None => {
            literal.contains('/')
                || !open
                || (whole
                    && !pattern.contains("**")
                    && !pattern.contains("//")
                    && !pattern.contains(':')
                    // `mailto*` and `*hello*` match an address with no `/`.
                    && !(handed && !pattern.contains('/')))
        }
    };
    if !bad {
        return None;
    }
    let tail = pattern.trim_start_matches('*');
    // `*api*` begins anywhere, the others at a segment.
    let (sep, tail) = match tail.strip_prefix('/') {
        Some(tail) => ("/", tail),
        None if tail.len() < pattern.len() => ("", tail),
        None => ("/", tail),
    };
    Some(format!(
        "no address matches {pattern:?}: a pattern covers the whole address, `https://` and the \
         host with it, and `*` stops at a `/`; write \"**{sep}{tail}\" for any host"
    ))
}
