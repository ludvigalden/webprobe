//! The cookie jar file: what a `cookies save=` read writes and
//! `load-cookies` takes back. One JSON object, `format` naming the
//! layout and its version, and every cookie with its scope, flags and
//! expiry, so a jar carried between runs (or kept by another tool)
//! restores the same jar.

use serde_json::{Map, Value as Json, json};
use webprobe_driver::{CookieRecord, CookieWrite};

/// The layout's name and version.
pub(crate) const FORMAT: &str = "webprobe-cookie-jar/1";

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

/// The jar writes of a jar file, or why it is not one. A cookie whose
/// domain starts with a dot is a domain cookie and is written by its
/// domain; any other is host-only and is written by its URL, so the
/// restored cookie matches exactly the hosts the saved one did.
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<CookieWrite>, String> {
    let doc: Json =
        serde_json::from_slice(bytes).map_err(|error| format!("it is not JSON: {error}"))?;
    if doc.get("format").and_then(Json::as_str) != Some(FORMAT) {
        return Err(format!("its `format` is not {FORMAT:?}"));
    }
    let Some(cookies) = doc.get("cookies").and_then(Json::as_array) else {
        return Err("it has no `cookies` list".to_owned());
    };
    let mut writes = Vec::with_capacity(cookies.len());
    for (index, cookie) in cookies.iter().enumerate() {
        let text = |key: &str| cookie.get(key).and_then(Json::as_str).map(str::to_owned);
        let flag = |key: &str| cookie.get(key).and_then(Json::as_bool);
        let (Some(name), Some(value), Some(domain)) = (text("name"), text("value"), text("domain"))
        else {
            return Err(format!("cookie {index} lacks a name, value or domain"));
        };
        if name.is_empty() || domain.trim_start_matches('.').is_empty() {
            return Err(format!("cookie {index} has an empty name or domain"));
        }
        let path = text("path").filter(|path| path.starts_with('/'));
        let secure = flag("secure");
        let (url, domain) = if domain.starts_with('.') {
            (None, Some(domain))
        } else {
            let scheme = if secure == Some(true) {
                "https"
            } else {
                "http"
            };
            let at = path.as_deref().unwrap_or("/");
            (Some(format!("{scheme}://{domain}{at}")), None)
        };
        writes.push(CookieWrite {
            name,
            value,
            url,
            domain,
            path,
            secure,
            http_only: flag("http_only"),
            same_site: text("same_site").filter(|same| !same.is_empty()),
            expires: cookie
                .get("expires")
                .and_then(Json::as_f64)
                .filter(|expires| *expires > 0.0),
        });
    }
    Ok(writes)
}
