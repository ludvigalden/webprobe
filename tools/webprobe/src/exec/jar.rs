//! The cookie jar file: what a `cookies save=` read writes and
//! `load-cookies` takes back. One JSON object, `format` naming the
//! layout and its version, and every cookie with its scope, flags and
//! expiry, so a jar carried between runs (or kept by another tool)
//! restores the same jar.

use serde_json::{Map, Value as Json, json};
use webprobe_driver::{CookieRecord, CookieWrite};

/// The layout's name and version.
pub(crate) const FORMAT: &str = webprobe_vet::jar::FORMAT;

/// The jar file of the cookies a read returned, as pretty JSON.
pub(crate) fn encode(cookies: &[CookieRecord]) -> String {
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
    let mut text = serde_json::to_string_pretty(&json!({ "format": FORMAT, "cookies": cookies }))
        .unwrap_or_default();
    text.push('\n');
    text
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
