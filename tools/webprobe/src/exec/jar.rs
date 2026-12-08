//! The cookie jar file: what a `cookies save=` read writes and
//! `load-cookies` takes back. One JSON object, `format` naming the
//! layout and its version, and every cookie with its scope, flags and
//! expiry, so a jar carried between runs (or kept by another tool)
//! restores the same jar. A saved jar also names when it was saved and
//! the pages it was read beside; both are additive, and a reader takes
//! a jar without them.

use serde_json::{Map, Value as Json, json};
use webprobe_driver::{CookieRecord, CookieWrite};

/// The layout's name and version.
pub(crate) const FORMAT: &str = webprobe_vet::jar::FORMAT;

/// The jar file of the cookies a read returned, as pretty JSON: the
/// `format`, `saved_at` (RFC 3339, UTC) and the `urls` of the pages the
/// context held when it was saved, beside the cookies.
pub(crate) fn encode(cookies: &[CookieRecord], saved_at_ms: u64, urls: &[String]) -> String {
    let cookies: Vec<Json> = cookies
        .iter()
        .map(|cookie| {
            let mut entry = Map::new();
            entry.insert("name".to_owned(), json!(cookie.name));
            entry.insert("value".to_owned(), json!(cookie.value));
            entry.insert("domain".to_owned(), json!(cookie.domain));
            entry.insert("path".to_owned(), json!(cookie.path));
            entry.insert("expires".to_owned(), json!(cookie.expires));
            entry.insert("secure".to_owned(), json!(cookie.secure));
            entry.insert("http_only".to_owned(), json!(cookie.http_only));
            if !cookie.same_site.is_empty() {
                entry.insert("same_site".to_owned(), json!(cookie.same_site));
            }
            Json::Object(entry)
        })
        .collect();
    let urls: Vec<String> = urls.iter().map(|url| scrub_url(url)).collect();
    let mut text = serde_json::to_string_pretty(&json!({
        "format": FORMAT,
        "saved_at": rfc3339(saved_at_ms),
        "urls": urls,
        "cookies": cookies,
    }))
    .unwrap_or_default();
    text.push('\n');
    text
}

/// `ms` since the epoch as an RFC 3339 UTC time, to the second.
pub(crate) fn rfc3339(ms: u64) -> String {
    let seconds = ms / 1000;
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // The civil date of a day count since the epoch (the proleptic
    // Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// A page url as the jar lists it: scheme, host, port and path. The
/// userinfo, query and fragment can carry a token the jar's reader
/// never asked to hold, so they never reach the file.
pub(crate) fn scrub_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.split(['?', '#']).next().unwrap_or_default().to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let path = tail.split(['?', '#']).next().unwrap_or_default();
    format!("{scheme}://{host}{path}")
}

/// The jar writes of a jar file, or why it is not one: vet's reading of
/// the file, as the driver writes it.
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<CookieWrite>, String> {
    Ok(webprobe_vet::jar::decode(bytes)?
        .into_iter()
        .map(|cookie| CookieWrite {
            name: cookie.name,
            value: cookie.value,
            url: cookie.url,
            domain: cookie.domain,
            path: cookie.path,
            secure: cookie.secure,
            http_only: cookie.http_only,
            same_site: cookie.same_site,
            expires: cookie.expires,
        })
        .collect())
}
