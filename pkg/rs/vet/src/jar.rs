//! Reading a cookie jar file: what `load-cookies` takes back and vet
//! judges before the lease. One JSON object, `format` naming the layout
//! and its version, and every cookie with its scope, flags and expiry.

use serde_json::Value as Json;

/// The layout's name and version.
pub const FORMAT: &str = "webprobe-cookie-jar/1";

/// One cookie of a jar file, as a browser writes it back. A cookie
/// whose domain starts with a dot is a domain cookie and is written by
/// its domain; any other is host-only and is written by its URL, so the
/// restored cookie matches exactly the hosts the saved one did.
///
/// Its `Debug` shows the cookie's value by length only.
#[derive(Clone, PartialEq)]
pub struct JarCookie {
    pub name: String,
    pub value: String,
    pub url: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    pub same_site: Option<String>,
    /// When the cookie expires, in seconds since the epoch; `None` is a
    /// session cookie.
    pub expires: Option<f64>,
}

impl std::fmt::Debug for JarCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JarCookie")
            .field("name", &self.name)
            .field("value", &format_args!("<{} bytes>", self.value.len()))
            .field("url", &self.url)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("same_site", &self.same_site)
            .field("expires", &self.expires)
            .finish()
    }
}

/// The cookies of a jar file, or why it is not one.
pub fn decode(bytes: &[u8]) -> Result<Vec<JarCookie>, String> {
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
        // A cookie may lack a name: `Set-Cookie: token` is a value alone.
        if domain.trim_start_matches('.').is_empty() {
            return Err(format!("cookie {index} has an empty domain"));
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
        writes.push(JarCookie {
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
